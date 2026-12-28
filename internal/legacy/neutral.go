// Нормализация извлечённых правил в нейтральный пакет.
//
// Правила нормализации:
//   - ключи объектов и сервисов детерминированы (хеш содержимого), поэтому
//     повторный прогон даёт побайтово тот же пакет;
//   - inline-порты превращаются в записи services.json, иначе ссылки правил
//     повиснут: в pfSense отдельных объектов сервисов нет;
//   - зоны берутся только из явного сопоставления, эвристик нет;
//   - всё нераспознанное попадает в issues, а не теряется молча; при наличии
//     issues статус BLOCKED_BY_CONVERSION_ERRORS, и гейт intake/pt не пропустит.
//
// Путь: internal/legacy/neutral.go
package legacy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"migrator-go/internal/intake/pt"
)

// Статусы отчёта совпадают с референсным конвертером.
const (
	StatusReady   = "READY_FOR_MANUAL_MAPPING"
	StatusBlocked = "BLOCKED_BY_CONVERSION_ERRORS"
)

// ZoneMapping — обязательное сопоставление зон.
// Interfaces: имя интерфейса источника → имя зоны.
// DestZone: зона назначения. В pfSense её нет вовсе, поэтому оператор обязан
// задать её явно; угадывать целевую зону нельзя.
type ZoneMapping struct {
	Interfaces map[string]string `json:"interfaces"`
	DestZone   string            `json:"dest_zone"`
}

// Issue — запись о том, что не удалось перенести однозначно.
type Issue struct {
	Rule   string `json:"rule"`
	Origin string `json:"origin"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// Counts — счётчики конвертации, все пять полей обязательны для гейта.
type Counts struct {
	FailedOperations int `json:"failed_operations"`
	Rules            int `json:"rules"`
	Networks         int `json:"networks"`
	NetworkGroups    int `json:"network_groups"`
	Services         int `json:"services"`
}

// Report — отчёт конвертации.
type Report struct {
	Source string  `json:"source"`
	Status string  `json:"status"`
	Counts Counts  `json:"counts"`
	Issues []Issue `json:"issues"`
	Notes  []string `json:"notes"`
}

// Package — нейтральный пакет плюс отчёт.
type Package struct {
	NetworkLists []pt.NetworkList
	Services     []pt.Service
	Rules        []pt.FirewallRule
	Report       Report
}

func hashKey(prefix, content string) string {
	sum := sha256.Sum256([]byte(content))
	return prefix + hex.EncodeToString(sum[:])[:12]
}

// safeName приводит строку к имени без управляющих символов и пробелов.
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

// isIPv4Value сообщает, является ли строка IPv4-адресом или подсетью.
func isIPv4Value(s string) bool {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return err == nil && p.Addr().Is4()
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// Build нормализует правила в нейтральный пакет.
// Ошибка возвращается только при структурной проблеме входа; всё, что
// касается неоднозначности данных, фиксируется в issues.
func Build(rules []RawRule, zm ZoneMapping, sourceName string) (Package, error) {
	pkg := Package{
		NetworkLists: []pt.NetworkList{},
		Services:     []pt.Service{},
		Rules:        []pt.FirewallRule{},
		Report: Report{
			Source: sourceName,
			Status: StatusReady,
			Issues: []Issue{},
			Notes: []string{
				"Пакет получен из выгрузки стороннего МСЭ; совпадение с реальной выгрузкой проверяется на санитайзненном образце.",
				"Все правила переносятся выключенными; включение — ручная операция оператора.",
				"Зоны взяты из явного сопоставления; эвристики не применялись.",
			},
		},
	}

	netByValue := make(map[string]string)
	svcByKey := make(map[string]bool)
	addIssue := func(r RawRule, kind, detail string) {
		pkg.Report.Issues = append(pkg.Report.Issues, Issue{
			Rule:   fmt.Sprintf("rule-%04d", r.Index),
			Origin: r.Origin,
			Kind:   kind,
			Detail: detail,
		})
	}

	// addressSel строит выборку адресов и при необходимости создаёт объект.
	addressSel := func(r RawRule, anyFlag, value string) pt.Selection {
		if anyFlag == "1" {
			return pt.Selection{Any: true, Refs: []string{}}
		}
		v := strings.TrimSpace(value)
		if v == "" {
			addIssue(r, "empty_address", "адрес не задан и не помечен как any")
			return pt.Selection{Any: true, Refs: []string{}}
		}
		if !isIPv4Value(v) {
			addIssue(r, "unresolved_address",
				fmt.Sprintf("значение %q не IPv4: псевдонимы и IPv6 требуют отдельного разбора", v))
			return pt.Selection{Any: true, Refs: []string{}}
		}
		key, exists := netByValue[v]
		if !exists {
			key = hashKey("net-", v)
			netByValue[v] = key
			member := pt.Member{Type: "cidr", Value: v}
			if !strings.Contains(v, "/") {
				member = pt.Member{Type: "cidr", Value: v + "/32"}
			}
			pkg.NetworkLists = append(pkg.NetworkLists, pt.NetworkList{
				Key:     key,
				Name:    "NET_" + safeName(v),
				Members: []pt.Member{member},
			})
		}
		return pt.Selection{Any: false, Refs: []string{key}}
	}

	for _, r := range rules {
		f := r.Fields
		action := strings.TrimSpace(f["action"])
		if action != "accept" && action != "drop" {
			addIssue(r, "unknown_action", fmt.Sprintf("действие %q не сопоставлено профилем", f["action"]))
			continue
		}
		if strings.EqualFold(f["ipprotocol"], "inet6") {
			addIssue(r, "ipv6", "IPv6 требует отдельного преобразования")
			continue
		}

		iface := strings.TrimSpace(f["interface"])
		srcZone := zm.Interfaces[iface]
		if srcZone == "" {
			addIssue(r, "unmapped_zone", fmt.Sprintf("интерфейс %q не сопоставлен зоне", iface))
			continue
		}
		if zm.DestZone == "" {
			addIssue(r, "unmapped_zone", "не задана зона назначения (dest_zone)")
			continue
		}

		proto := strings.ToLower(strings.TrimSpace(f["protocol"]))
		switch proto {
		case "tcp", "udp", "icmp":
		case "":
			proto = "tcp"
		default:
			addIssue(r, "unsupported_protocol", fmt.Sprintf("протокол %q вне объёма L3/L4", proto))
			continue
		}

		srcPorts := []string{}
		dstPorts := []string{}
		if proto == "tcp" || proto == "udp" {
			if p := strings.TrimSpace(f["src_port"]); p != "" {
				srcPorts = append(srcPorts, p)
			}
			if p := strings.TrimSpace(f["dst_port"]); p != "" {
				dstPorts = append(dstPorts, p)
			}
		} else if strings.TrimSpace(f["dst_port"]) != "" || strings.TrimSpace(f["src_port"]) != "" {
			addIssue(r, "ports_on_portless_proto",
				fmt.Sprintf("протокол %s не может иметь порты", proto))
			continue
		}

		svcIdentity := proto + "|" + strings.Join(srcPorts, ",") + "|" + strings.Join(dstPorts, ",")
		svcKey := hashKey("svc-", svcIdentity)
		if !svcByKey[svcKey] {
			svcByKey[svcKey] = true
			pkg.Services = append(pkg.Services, pt.Service{
				Key:              svcKey,
				Name:             "SVC_" + safeName(svcIdentity),
				Protocol:         proto,
				SourcePorts:      srcPorts,
				DestinationPorts: dstPorts,
			})
		}

		srcSel := addressSel(r, f["src_any"], f["src_addr"])
		dstSel := addressSel(r, f["dst_any"], f["dst_addr"])

		seq := len(pkg.Rules) + 1
		key := fmt.Sprintf("rule-%04d", seq)
		descr := strings.TrimSpace(f["descr"])
		description := fmt.Sprintf("Original rule: %s\n%s\nMIG:%s", descr, r.Origin, key)
		disabled := f["disabled"] == "1"

		pkg.Rules = append(pkg.Rules, pt.FirewallRule{
			Key:                  key,
			Sequence:             seq,
			Name:                 fmt.Sprintf("MIG_%05d_%s", seq, hashKey("", r.Origin+descr)[:8]),
			Description:          description,
			Action:               action,
			DesiredEnabled:       !disabled && action == "accept",
			Logging:              f["log"] == "1",
			SourceAddresses:      srcSel,
			DestinationAddresses: dstSel,
			Services:             pt.Selection{Any: false, Refs: []string{svcKey}},
			SourceZones:          []pt.ZoneRef{{Source: srcZone, Target: srcZone}},
			DestinationZones:     []pt.ZoneRef{{Source: zm.DestZone, Target: zm.DestZone}},
		})
	}

	sort.Slice(pkg.NetworkLists, func(i, j int) bool { return pkg.NetworkLists[i].Key < pkg.NetworkLists[j].Key })
	sort.Slice(pkg.Services, func(i, j int) bool { return pkg.Services[i].Key < pkg.Services[j].Key })

	pkg.Report.Counts = Counts{
		FailedOperations: len(pkg.Report.Issues),
		Rules:            len(pkg.Rules),
		Networks:         len(pkg.NetworkLists),
		NetworkGroups:    0,
		Services:         len(pkg.Services),
	}
	if len(pkg.Report.Issues) > 0 {
		pkg.Report.Status = StatusBlocked
	}
	return pkg, nil
}

// Write сохраняет четыре файла пакета. Запись атомарная: сначала .tmp,
// затем переименование, чтобы частичный пакет не попал под чтение.
func (p Package) Write(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("legacy: каталог %s: %w", dir, err)
	}
	items := []struct {
		name string
		data any
	}{
		{"network_lists.json", p.NetworkLists},
		{"services.json", p.Services},
		{"firewall_rules.json", p.Rules},
		{"conversion_report.json", p.Report},
	}
	for _, it := range items {
		b, err := json.MarshalIndent(it.data, "", "  ")
		if err != nil {
			return fmt.Errorf("legacy: сериализация %s: %w", it.name, err)
		}
		path := filepath.Join(dir, it.name)
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
			return fmt.Errorf("legacy: запись %s: %w", tmp, err)
		}
		if err := os.Rename(tmp, path); err != nil {
			return fmt.Errorf("legacy: фиксация %s: %w", path, err)
		}
	}
	return nil
}