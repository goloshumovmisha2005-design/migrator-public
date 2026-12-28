// Разбор текстовой конфигурации FortiGate в ссылочную модель.
//
// Механизм — построчный разбор с состоянием config / edit / set / next / end.
// Структура взята из публично документированного синтаксиса FortiOS;
// совпадение с конкретной реальной выгрузкой не проверено: [УТОЧНИТЬ].
//
// Границы объёма: firewall address, addrgrp, service custom, service group,
// policy. NAT, VIP, профили безопасности вне объёма.
//
// Путь: internal/legacy/fortigate.go
package legacy

import (
	"fmt"
	"strings"
)

// splitQuoted разбивает строку по пробелам, сохраняя содержимое кавычек.
func splitQuoted(s string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	for _, r := range s {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// ParseFortiGate разбирает конфигурацию FortiOS в ссылочную модель.
func ParseFortiGate(data []byte) (RefModel, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return RefModel{}, fmt.Errorf("legacy: fortigate: пустая конфигурация")
	}
	m := RefModel{Source: "fortigate"}
	addIssue := func(origin, kind, detail string) {
		m.Issues = append(m.Issues, Issue{Origin: origin, Kind: kind, Detail: detail})
	}

	section := ""
	var curAddr *RefAddress
	var curSvc *RefService
	var curRule *RefRule
	editID := ""
	lineNo := 0

	flushEdit := func() {
		if curAddr != nil {
			m.Addresses = append(m.Addresses, *curAddr)
			curAddr = nil
		}
		if curSvc != nil {
			m.Services = append(m.Services, *curSvc)
			curSvc = nil
		}
		if curRule != nil {
			m.Rules = append(m.Rules, *curRule)
			curRule = nil
		}
		editID = ""
	}

	for _, raw := range strings.Split(text, "\n") {
		lineNo++
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		toks := splitQuoted(line)
		if len(toks) == 0 {
			continue
		}
		origin := fmt.Sprintf("line %d", lineNo)
		head := strings.ToLower(toks[0])

		switch head {
		case "config":
			flushEdit()
			if len(toks) < 2 {
				continue
			}
			section = strings.ToLower(strings.Join(toks[1:], " "))
			continue
		case "end":
			flushEdit()
			section = ""
			continue
		case "next":
			flushEdit()
			continue
		case "edit":
			flushEdit()
			if len(toks) < 2 {
				continue
			}
			editID = toks[1]
			switch section {
			case "firewall address":
				curAddr = &RefAddress{ID: editID, Kind: RefNetwork}
			case "firewall addrgrp":
				curAddr = &RefAddress{ID: editID, Kind: RefGroup}
			case "firewall service custom":
				curSvc = &RefService{ID: editID}
			case "firewall service group":
				curSvc = &RefService{ID: editID}
			case "firewall policy":
				curRule = &RefRule{
					Origin: origin, Name: editID,
					Action: "drop", Enabled: true,
				}
			default:
				// Прочие секции вне объёма: молча игнорируем, они не политики L3/L4.
			}
			continue
		case "set":
			if len(toks) < 2 {
				continue
			}
			key := strings.ToLower(toks[1])
			vals := toks[2:]
			switch {
			case curAddr != nil:
				switch key {
				case "subnet":
					if len(vals) >= 2 {
						if n, ok := maskToPrefix(vals[1]); ok {
							curAddr.Kind, curAddr.CIDR = RefNetwork, vals[0]+"/"+fmt.Sprint(n)
						}
					}
				case "start-ip":
					curAddr.Kind, curAddr.From = RefRange, vals[0]
				case "end-ip":
					curAddr.Kind, curAddr.To = RefRange, vals[0]
				case "member":
					curAddr.Members = append(curAddr.Members, vals...)
				case "type":
					if strings.EqualFold(vals[0], "iprange") {
						curAddr.Kind = RefRange
					}
				}
			case curSvc != nil:
				switch key {
				case "tcp-portrange":
					curSvc.Protocol = "tcp"
					curSvc.DstPorts = append(curSvc.DstPorts, vals...)
				case "udp-portrange":
					curSvc.Protocol = "udp"
					curSvc.DstPorts = append(curSvc.DstPorts, vals...)
				case "protocol":
					if strings.EqualFold(vals[0], "ICMP") {
						curSvc.Protocol = "icmp"
						curSvc.DstPorts = nil
					}
				case "member":
					curSvc.Members = append(curSvc.Members, vals...)
				}
			case curRule != nil:
				switch key {
				case "name":
					if len(vals) > 0 {
						curRule.Name = vals[0]
					}
				case "srcintf":
					if len(vals) > 0 {
						curRule.SrcInterface = vals[0]
					}
				case "dstintf":
					if len(vals) > 0 {
						curRule.DstInterface = vals[0]
					}
				case "srcaddr":
					curRule.Sources = append(curRule.Sources, vals...)
				case "dstaddr":
					curRule.Destinations = append(curRule.Destinations, vals...)
				case "service":
					curRule.Services = append(curRule.Services, vals...)
				case "action":
					if len(vals) > 0 {
						switch strings.ToLower(vals[0]) {
						case "accept":
							curRule.Action = "accept"
						case "deny":
							curRule.Action = "drop"
						default:
							addIssue(origin, "unknown_action", fmt.Sprintf("действие %q", vals[0]))
						}
					}
				case "status":
					curRule.Enabled = len(vals) > 0 && strings.EqualFold(vals[0], "enable")
				case "logtraffic":
					curRule.Logging = len(vals) > 0 && !strings.EqualFold(vals[0], "disable")
				}
			}
			continue
		}
	}
	flushEdit()
	return m, nil
}