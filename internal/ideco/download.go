// internal/ideco/download.go
// Потоковое скачивание файловых методов (бэкапы, CSV-выгрузки) и проверка
// контрольной суммы по нескольким вариантам упаковки.
//
// Client.send обрезает ответы на maxRespBytes и парсит JSON — для файлов
// не годится. Здесь отдельный путь: политика реестра проверяется, тело
// пишется на диск потоком, md5 считается на лету.
//
// Имена хелперов намеренно отличаются от хелперов в backup.go, чтобы файл
// собирался с любой его версией.
package ideco

import (
	"archive/tar"
	"compress/bzip2"
	"crypto/md5"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DownloadResult — факт скачивания: куда, сколько байт, md5 сырых байт.
type DownloadResult struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
	MD5  string `json:"md5"`
}

// Download скачивает файловый метод в dest. Файл не должен существовать:
// перезапись молча запрещена, чтобы не потерять ранее снятую копию.
// Права 0600: тело бэкапа содержит полную конфигурацию устройства.
func (c *Client) Download(path, dest string) (DownloadResult, error) {
	res := DownloadResult{Path: dest}
	op, ok := Classify("GET", path)
	if !ok {
		return res, fmt.Errorf("метод GET %s не в реестре: запрещён по умолчанию", path)
	}
	if op.Risk != RiskRead {
		return res, fmt.Errorf("GET %s имеет класс %s, скачивание разрешено только для read", path, op.Risk)
	}
	if err := CheckPolicy(c.cfg, op); err != nil {
		return res, err
	}
	if !c.open {
		return res, ErrNotLoggedIn
	}
	u, err := c.endpoint(path, nil)
	if err != nil {
		return res, err
	}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Accept", "*/*")
	resp, err := c.hc.Do(req)
	if err != nil {
		return res, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case 302:
		return res, ErrRedirect
	case 401:
		return res, ErrUnauthorized
	default:
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return res, &HTTPError{Code: resp.StatusCode, Path: path, Body: strings.TrimSpace(string(b))}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return res, err
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return res, err
	}
	h := md5.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), resp.Body)
	syncErr := f.Sync()
	closeErr := f.Close()
	res.Size = n
	res.MD5 = fmt.Sprintf("%x", h.Sum(nil))
	if copyErr != nil {
		return res, copyErr
	}
	if syncErr != nil {
		return res, syncErr
	}
	if closeErr != nil {
		return res, closeErr
	}
	return res, nil
}

// ChecksumReport — какой вариант упаковки совпал с суммой из списка.
// Candidates содержит все посчитанные суммы: по ним видно семантику поля.
type ChecksumReport struct {
	Listed     string            `json:"listed"`
	Variant    string            `json:"variant"`
	Verified   bool              `json:"verified"`
	SizeLocal  int64             `json:"size_local"`
	Candidates map[string]string `json:"candidates"`
}

// CandidateKeys — детерминированный порядок вывода вариантов.
func (r ChecksumReport) CandidateKeys() []string {
	out := make([]string, 0, len(r.Candidates))
	for k := range r.Candidates {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// VerifyFile считает md5 по вариантам и ищет совпадение с listed:
//
//	raw        — файл как скачан;
//	bunzip2    — после распаковки bzip2;
//	tar:<имя>  — член tar-архива внутри bzip2.
//
// Ошибки формата не фатальны: вариант просто не появляется в списке.
func VerifyFile(path, listed string) ChecksumReport {
	rep := ChecksumReport{Listed: listed, Candidates: map[string]string{}}
	sum, size, err := fileMD5(path)
	if err != nil {
		return rep
	}
	rep.SizeLocal = size
	rep.Candidates["raw"] = sum
	if strings.EqualFold(sum, listed) {
		rep.Variant, rep.Verified = "raw", true
		return rep
	}
	if dec := bzip2MD5(path); dec != "" {
		rep.Candidates["bunzip2"] = dec
		if strings.EqualFold(dec, listed) {
			rep.Variant, rep.Verified = "bunzip2", true
			return rep
		}
	}
	members := tarMD5s(path)
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		key := "tar:" + name
		rep.Candidates[key] = members[name]
		if strings.EqualFold(members[name], listed) {
			rep.Variant, rep.Verified = key, true
			return rep
		}
	}
	return rep
}

func fileMD5(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := md5.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), n, nil
}

func bzip2MD5(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, bzip2.NewReader(f)); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func tarMD5s(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	tr := tar.NewReader(bzip2.NewReader(f))
	for i := 0; i < 256; i++ {
		hdr, err := tr.Next()
		if err != nil {
			return out
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		h := md5.New()
		if _, err := io.Copy(h, tr); err != nil {
			return out
		}
		out[hdr.Name] = fmt.Sprintf("%x", h.Sum(nil))
	}
	return out
}