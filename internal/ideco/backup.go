// internal/ideco/backup.go
// Гейт безопасности: снимок конфигурации ДО любой записи плана.
//
// Семантика полей подтверждена на живом устройстве (21.18.8 FSTEK):
//   id   — имя файла вида backup-<дата>-...-.tbz;
//   size — размер именно этого .tbz (совпадает со скачанными байтами);
//   md5  — сумма ВНУТРЕННЕГО data.tar, а не скачанного файла.
// Поэтому контрольная сумма проверяется через VerifyFile (download.go),
// которая перебирает варианты raw / bunzip2 / tar:<имя>. Ожидаемый вариант
// на реальном API — tar:data.tar; на моке — raw.
//
// Скачивание и проверка суммы живут в download.go: одна реализация на пакет.
package ideco

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const backupCommentPrefix = "ideco-auto pre-apply "

// ErrBackupChecksum — ни один вариант md5 не совпал со значением из списка.
var ErrBackupChecksum = errors.New("ideco: md5 бэкапа не совпал ни по одному варианту")

type ProductVersion struct {
	Major       int    `json:"major"`
	Minor       int    `json:"minor"`
	Build       int    `json:"build"`
	Timestamp   int64  `json:"timestamp"`
	Vendor      string `json:"vendor"`
	Product     string `json:"product"`
	Kind        string `json:"kind"`
	ReleaseType string `json:"release_type"`
}

func (v ProductVersion) String() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Build)
}

type Backup struct {
	ID                 string         `json:"id"`
	Version            ProductVersion `json:"version"`
	Timestamp          float64        `json:"timestamp"`
	Comment            string         `json:"comment"`
	MD5                string         `json:"md5"`
	Size               int64          `json:"size"`
	FastRestoreAllowed bool           `json:"fast_restore_allowed"`
}

// GateResult — доказательство, что точка восстановления есть и она локальна.
type GateResult struct {
	BackupID           string `json:"backup_id"`
	Version            string `json:"version"`
	MD5                string `json:"md5"`
	MD5Verified        bool   `json:"md5_verified"`
	MD5Variant         string `json:"md5_variant"`
	Size               int64  `json:"size"`
	SizeLocal          int64  `json:"size_local"`
	FastRestoreAllowed bool   `json:"fast_restore_allowed"`
	LocalPath          string `json:"local_path"`
	Reused             bool   `json:"reused"`
}

func ListBackups(c *Client) ([]Backup, error) {
	var out []Backup
	if err := c.Get("/backup/backups", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func PreviousVersion(c *Client) (*ProductVersion, error) {
	var out struct {
		PreviousVersion *ProductVersion `json:"previous_version"`
	}
	if err := c.Get("/system_management/change_sys_root", nil, &out); err != nil {
		return nil, err
	}
	return out.PreviousVersion, nil
}

// gateComment детерминирован: зависит от хеша плана, не от времени.
// Повтор того же плана обязан найти тот же бэкап.
func gateComment(planHash string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(planHash))
	if len(h) < 16 {
		return "", errors.New("planHash: ожидается sha256 плана (не менее 16 hex-символов)")
	}
	for _, r := range h {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "", fmt.Errorf("planHash: недопустимый символ %q", r)
		}
	}
	s := backupCommentPrefix + h[:16]
	if len([]rune(s)) > 255 {
		return "", errors.New("comment бэкапа длиннее 255 символов")
	}
	return s, nil
}

func createBackup(c *Client, comment string) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	if err := c.Post("/backup/backups", map[string]any{"comment": comment}, &out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.ID) == "" {
		return "", errors.New("POST /backup/backups не вернул id")
	}
	return out.ID, nil
}

func findBackupByID(c *Client, id string) (Backup, error) {
	list, err := ListBackups(c)
	if err != nil {
		return Backup{}, err
	}
	for _, b := range list {
		if b.ID == id {
			return b, nil
		}
	}
	return Backup{}, fmt.Errorf("бэкап %s не найден в списке после создания", id)
}

// localName: на реальном API id — имя файла. Защищаемся от обхода пути.
func localName(id string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/\\") || strings.Contains(id, "..") {
		return "", fmt.Errorf("недопустимый id бэкапа для имени файла: %q", id)
	}
	return filepath.Base(id), nil
}

// EnsureBackup — обязательный шаг перед любым apply. Идемпотентен по comment:
// существующий бэкап плана переиспользуется, локальный файл принимается
// только при совпадении md5 по одному из вариантов упаковки.
func EnsureBackup(c *Client, planHash, dir string) (GateResult, error) {
	comment, err := gateComment(planHash)
	if err != nil {
		return GateResult{}, err
	}
	list, err := ListBackups(c)
	if err != nil {
		return GateResult{}, err
	}
	var matches []Backup
	for _, b := range list {
		if b.Comment == comment {
			matches = append(matches, b)
		}
	}
	if len(matches) > 1 {
		return GateResult{}, fmt.Errorf("найдено %d бэкапов с маркером %q; нужна ручная проверка",
			len(matches), comment)
	}

	var b Backup
	reused := false
	if len(matches) == 1 {
		b, reused = matches[0], true
	} else {
		id, err := createBackup(c, comment)
		if err != nil {
			return GateResult{}, err
		}
		b, err = findBackupByID(c, id)
		if err != nil {
			return GateResult{}, err
		}
	}
	if strings.TrimSpace(b.ID) == "" || strings.TrimSpace(b.MD5) == "" {
		return GateResult{}, fmt.Errorf("бэкап %q неполон: size=%d md5=%q", b.ID, b.Size, b.MD5)
	}
	name, err := localName(b.ID)
	if err != nil {
		return GateResult{}, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return GateResult{}, err
	}
	dest := filepath.Join(dir, name)
	res := GateResult{
		BackupID:           b.ID,
		Version:            b.Version.String(),
		MD5:                b.MD5,
		Size:               b.Size,
		FastRestoreAllowed: b.FastRestoreAllowed,
		LocalPath:          dest,
		Reused:             reused,
	}

	fresh := false
	if _, err := os.Stat(dest); err != nil {
		dl, err := c.Download("/backup/download/"+b.ID, dest)
		if err != nil {
			_ = os.Remove(dest)
			return res, err
		}
		res.SizeLocal = dl.Size
		fresh = true
	} else if fi, err := os.Stat(dest); err == nil {
		res.SizeLocal = fi.Size()
	}

	rep := VerifyFile(dest, b.MD5)
	res.MD5Variant, res.MD5Verified = rep.Variant, rep.Verified
	ev := map[string]any{
		"event": "BACKUP", "comment": comment, "backup_id": b.ID,
		"size_listed": b.Size, "size_local": res.SizeLocal,
		"md5_listed": b.MD5, "md5_variant": rep.Variant,
		"md5_candidates": rep.Candidates, "md5_verified": rep.Verified,
		"reused": reused, "downloaded": fresh, "local_path": dest,
	}
	if jerr := c.journal(ev); jerr != nil {
		return res, jerr
	}
	if !res.MD5Verified {
		return res, fmt.Errorf("%w: listed=%s candidates=%v; файл сохранён: %s",
			ErrBackupChecksum, b.MD5, rep.Candidates, dest)
	}
	if res.SizeLocal != b.Size {
		return res, fmt.Errorf("размер не совпал: список=%d, локально=%d; файл: %s",
			b.Size, res.SizeLocal, dest)
	}
	return res, nil
}