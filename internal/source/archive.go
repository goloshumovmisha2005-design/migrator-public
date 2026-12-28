// Распаковка .tar и .tar.gz (выгрузки Check Point ShowPolicyPackage /
// ExportImportPolicyPackage). Только чтение, без записи на устройства.
// Защита: tar-slip, лимиты размера и числа записей, отказ от
// symlinks/hardlinks/спецфайлов. Порядок записей детерминирован.
//
// Путь: internal/source/archive.go
package source

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

const (
	MaxArchiveEntries = 4000
	MaxArchiveTotal   = 256 << 20
)

// ArchiveEntry — одна распакованная запись.
type ArchiveEntry struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	Data   []byte `json:"-"`
}

// ArchiveResult — итог распаковки контейнера.
type ArchiveResult struct {
	Container string         `json:"container"`
	Entries   []ArchiveEntry `json:"entries"`
	Issues    []Issue        `json:"issues,omitempty"`
}

// LooksLikeArchive — gzip либо tar (магия "ustar" на смещении 257).
func LooksLikeArchive(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0x1F, 0x8B}) || hasTarMagic(data)
}

func hasTarMagic(b []byte) bool {
	return len(b) >= 512 && bytes.Equal(b[257:262], []byte("ustar"))
}

// ExpandArchive — раскрывает контейнер. Ошибка означает «это не tar»,
// частично прочитанный архив возвращается вместе с предупреждениями.
func ExpandArchive(data []byte) (ArchiveResult, error) {
	res := ArchiveResult{Container: "tar", Entries: []ArchiveEntry{}}
	raw := data
	if bytes.HasPrefix(data, []byte{0x1F, 0x8B}) {
		out, err := gunzipArchive(data)
		if err != nil {
			return res, err
		}
		raw = out
		res.Container = "tar.gz"
	}
	if !hasTarMagic(raw) {
		return res, fmt.Errorf("не tar-контейнер")
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	seen := map[string]bool{}
	total := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.Issues = append(res.Issues, Issue{Code: "archive_truncated", Detail: err.Error()})
			break
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		name, ok := safeEntryName(hdr.Name)
		if !ok {
			res.Issues = append(res.Issues, Issue{Code: "archive_unsafe_path", Detail: hdr.Name})
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			res.Issues = append(res.Issues, Issue{
				Code:   "archive_special_file",
				Detail: fmt.Sprintf("%s typeflag=%d", name, hdr.Typeflag),
			})
			continue
		}
		if hdr.Size < 0 || hdr.Size > MaxFileBytes {
			res.Issues = append(res.Issues, Issue{
				Code:   "archive_entry_too_large",
				Detail: fmt.Sprintf("%s size=%d", name, hdr.Size),
			})
			continue
		}
		if len(res.Entries) >= MaxArchiveEntries {
			res.Issues = append(res.Issues, Issue{
				Code: "archive_entries_truncated", Detail: fmt.Sprint(MaxArchiveEntries)})
			break
		}
		if total+int(hdr.Size) > MaxArchiveTotal {
			res.Issues = append(res.Issues, Issue{
				Code: "archive_total_truncated", Detail: fmt.Sprint(MaxArchiveTotal)})
			break
		}
		buf, err := io.ReadAll(io.LimitReader(tr, MaxFileBytes+1))
		if err != nil {
			res.Issues = append(res.Issues, Issue{Code: "archive_read_failed", Detail: name})
			continue
		}
		if len(buf) > MaxFileBytes {
			res.Issues = append(res.Issues, Issue{Code: "archive_entry_too_large", Detail: name})
			continue
		}
		if seen[name] {
			res.Issues = append(res.Issues, Issue{Code: "archive_duplicate_name", Detail: name})
			continue
		}
		seen[name] = true
		total += len(buf)
		res.Entries = append(res.Entries, ArchiveEntry{
			Name: name, Size: len(buf), SHA256: Hash(buf), Data: buf,
		})
	}
	sort.Slice(res.Entries, func(i, j int) bool { return res.Entries[i].Name < res.Entries[j].Name })
	if len(res.Entries) == 0 {
		res.Issues = append(res.Issues, Issue{Code: "archive_empty", Detail: res.Container})
	}
	tmp := Document{Issues: res.Issues}
	tmp.Finalize()
	res.Issues = tmp.Issues
	return res, nil
}

func gunzipArchive(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, MaxArchiveTotal+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxArchiveTotal {
		return nil, fmt.Errorf("распакованный поток больше %d байт", MaxArchiveTotal)
	}
	return out, nil
}

// safeEntryName — нормализация и запрет выхода за каталог назначения.
func safeEntryName(raw string) (string, bool) {
	s := strings.ReplaceAll(raw, "\\", "/")
	if s == "" || strings.HasPrefix(s, "/") {
		return "", false
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return "", false
		}
	}
	clean := path.Clean(s)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	if strings.Contains(clean, "/../") {
		return "", false
	}
	return clean, true
}

// StripArchiveExt — имя каталога для распакованного архива.
func StripArchiveExt(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"):
		return name[:len(name)-7]
	case strings.HasSuffix(lower, ".tgz"):
		return name[:len(name)-4]
	case strings.HasSuffix(lower, ".tar"):
		return name[:len(name)-4]
	default:
		return name
	}
}