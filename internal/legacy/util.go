// Вспомогательные функции для пакетов legacy: детерминированные ключи,
// безопасные имена, проверка IPv4, служебные преобразования.
//
// Путь: internal/legacy/util.go
package legacy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"

	"migrator-go/internal/intake/pt"
)

// hashKey строит детерминированный ключ с префиксом из содержимого.
func hashKey(prefix, content string) string {
	sum := sha256.Sum256([]byte(content))
	return prefix + hex.EncodeToString(sum[:])[:12]
}

// safeName превращает строку в имя, допустимое для сетевых объектов:
// только латиница, цифры и подчёркивания; длина до 48 символов.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		out = "OBJ"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// isIPv4Value проверяет, является ли строка IPv4-адресом или подсетью.
func isIPv4Value(s string) bool {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return err == nil && p.Addr().Is4()
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// allMemberRefs сообщает, что все члены списка — ссылки.
func allMemberRefs(ms []pt.Member) bool {
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		if m.Type != pt.MemberRef {
			return false
		}
	}
	return true
}

// refsToMembers преобразует список ключей в члены-ссылки.
func refsToMembers(refs []string) []pt.Member {
	out := make([]pt.Member, 0, len(refs))
	for _, r := range refs {
		out = append(out, pt.Member{Type: pt.MemberRef, Ref: r})
	}
	return out
}

// firstNonEmpty возвращает первый непустой результат Select по списку путей.
func firstNonEmpty(n *Node, paths ...string) []*Node {
	for _, p := range paths {
		if got := n.Select(p); len(got) > 0 {
			return got
		}
	}
	return nil
}

// maskToPrefix переводит маску 255.255.255.0 в длину префикса.
// Разрывная маска отклоняется.
func maskToPrefix(mask string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(mask), ".")
	if len(parts) != 4 {
		return 0, false
	}
	var v uint32
	for _, p := range parts {
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return 0, false
			}
			n = n*10 + int(c-'0')
		}
		if n < 0 || n > 255 {
			return 0, false
		}
		v = v<<8 | uint32(n)
	}
	bits := 0
	seenZero := false
	for i := 31; i >= 0; i-- {
		if v&(1<<uint(i)) != 0 {
			if seenZero {
				return 0, false
			}
			bits++
		} else {
			seenZero = true
		}
	}
	return bits, true
}

// srcExt возвращает расширение файла по формату.
func srcExt(format string) string {
	switch format {
	case FormatPfSense:
		return ".xml"
	case FormatCheckPoint:
		return ".json"
	default:
		return ".conf"
	}
}

// dummyFmt — заглушка, чтобы импорт fmt не удалялся автоматически
// инструментами, если понадобится в отладке. Можно безопасно удалить.
var _ = fmt.Sprint