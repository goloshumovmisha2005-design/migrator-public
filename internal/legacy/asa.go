// Разбор текстовой конфигурации Cisco ASA в ссылочную модель.
//
// Механизм — построчный разбор с состоянием, а не дерево: конфигурация ASA
// состоит из блоков object / object-group и однострочных access-list.
// Структура взята из публично документированного синтаксиса ASA; совпадение
// с конкретной реальной выгрузкой не проверено: [УТОЧНИТЬ].
//
// Сервисы дедуплицируются по содержимому (протокол и порты): в ASA каждое
// правило несёт порты inline, и без дедупа конфиг из 500 правил дал бы 500
// почти одинаковых сервисов. Именованные object service сохраняют свой
// идентификатор, потому что правила могут ссылаться на них по имени;
// безымянные inline-сервисы переиспользуют уже созданный с тем же содержимым.
//
// Границы объёма: только L3/L4. Протокол ip (любой протокол) не имеет
// представления в нейтральном контракте и даёт issue, а не молчаливую
// подстановку tcp. NAT, VPN, инспекции вне объёма.
//
// Путь: internal/legacy/asa.go
package legacy

import (
	"fmt"
	"strings"
)

// svcContentKey строит ключ дедупликации сервиса по значимым полям.
func svcContentKey(proto string, ports []string) string {
	return strings.ToLower(proto) + "|" + strings.Join(ports, ",")
}

// ParseASA разбирает конфигурацию ASA в ссылочную модель.
// Ошибка возвращается только при пустом входе; неоднозначности идут в Issues.
func ParseASA(data []byte) (RefModel, error) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return RefModel{}, fmt.Errorf("legacy: asa: пустая конфигурация")
	}
	m := RefModel{Source: "cisco-asa"}
	addIssue := func(origin, kind, detail string) {
		m.Issues = append(m.Issues, Issue{Origin: origin, Kind: kind, Detail: detail})
	}

	var curKind, curID string
	var curAddr *RefAddress
	var curSvc *RefService
	aclZone := map[string]string{}
	svcByContent := map[string]string{}
	inlineSeq := 0

	flush := func() {
		if curAddr != nil {
			m.Addresses = append(m.Addresses, *curAddr)
			curAddr = nil
		}
		if curSvc != nil {
			m.Services = append(m.Services, *curSvc)
			// Именованный сервис регистрируется как кандидат для переиспользования,
			// но сам сохраняет свой идентификатор.
			if len(curSvc.Members) == 0 && curSvc.Protocol != "" {
				k := svcContentKey(curSvc.Protocol, curSvc.DstPorts)
				if _, exists := svcByContent[k]; !exists {
					svcByContent[k] = curSvc.ID
				}
			}
			curSvc = nil
		}
		curKind, curID = "", ""
	}

	// inlineAddr создаёт адрес для конструкции без имени: host / subnet / range.
	inlineAddr := func(kind, cidr, from, to string) string {
		inlineSeq++
		id := fmt.Sprintf("inline-%04d", inlineSeq)
		m.Addresses = append(m.Addresses, RefAddress{
			ID: id, Kind: kind, CIDR: cidr, From: from, To: to,
		})
		return id
	}

	// internService возвращает идентификатор сервиса с данным содержимым,
	// создавая новый только при отсутствии эквивалента.
	internService := func(proto string, ports []string) string {
		k := svcContentKey(proto, ports)
		if id, ok := svcByContent[k]; ok {
			return id
		}
		inlineSeq++
		id := fmt.Sprintf("inline-svc-%04d", inlineSeq)
		m.Services = append(m.Services, RefService{ID: id, Protocol: proto, DstPorts: ports})
		svcByContent[k] = id
		return id
	}

	// takeAddr читает адресную часть access-list и возвращает ссылку и остаток.
	takeAddr := func(toks []string, origin string) (string, []string, bool) {
		if len(toks) == 0 {
			return "", nil, false
		}
		switch strings.ToLower(toks[0]) {
		case "any", "any4":
			return "any", toks[1:], true
		case "host":
			if len(toks) < 2 || !isIPv4Value(toks[1]) {
				addIssue(origin, "unsupported_address", "host без корректного IPv4")
				return "", nil, false
			}
			return inlineAddr(RefHost, toks[1]+"/32", "", ""), toks[2:], true
		case "object", "object-group":
			if len(toks) < 2 {
				addIssue(origin, "unresolved_reference", "object без имени")
				return "", nil, false
			}
			return toks[1], toks[2:], true
		default:
			if len(toks) >= 2 && isIPv4Value(toks[0]) {
				if n, ok := maskToPrefix(toks[1]); ok {
					return inlineAddr(RefNetwork, toks[0]+"/"+fmt.Sprint(n), "", ""), toks[2:], true
				}
			}
			addIssue(origin, "unsupported_address",
				fmt.Sprintf("нераспознанная адресная часть %q", strings.Join(toks, " ")))
			return "", nil, false
		}
	}

	for lineNo, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ":") {
			continue
		}
		toks := strings.Fields(line)
		if len(toks) == 0 {
			continue
		}
		origin := fmt.Sprintf("line %d", lineNo+1)
		head := strings.ToLower(toks[0])

		switch head {
		case "object":
			flush()
			if len(toks) < 3 {
				addIssue(origin, "malformed_object", "object без типа или имени")
				continue
			}
			curKind, curID = strings.ToLower(toks[1]), toks[2]
			switch curKind {
			case "network":
				curAddr = &RefAddress{ID: curID, Kind: RefNetwork}
			case "service":
				curSvc = &RefService{ID: curID}
			default:
				addIssue(origin, "unsupported_object_type",
					fmt.Sprintf("object %s вне объёма L3/L4", curKind))
				curKind = ""
			}
			continue

		case "object-group":
			flush()
			if len(toks) < 3 {
				addIssue(origin, "malformed_object", "object-group без типа или имени")
				continue
			}
			curKind, curID = strings.ToLower(toks[1]), toks[2]
			switch curKind {
			case "network":
				curAddr = &RefAddress{ID: curID, Kind: RefGroup}
			case "service":
				// Протокол в заголовке группы не используется: каждая строка
				// service-object несёт свой протокол.
				curSvc = &RefService{ID: curID}
			default:
				addIssue(origin, "unsupported_object_type",
					fmt.Sprintf("object-group %s вне объёма L3/L4", curKind))
				curKind = ""
			}
			continue

		case "access-group":
			// access-group ACL in interface IFACE — пять токенов,
			// interface на индексе 3, имя интерфейса на индексе 4.
			flush()
			if len(toks) >= 5 && strings.EqualFold(toks[3], "interface") {
				aclZone[toks[1]] = toks[4]
			}
			continue

		case "access-list":
			flush()
			if len(toks) < 3 {
				continue
			}
			acl := toks[1]
			if strings.EqualFold(toks[2], "remark") {
				continue
			}
			idx := 2
			if strings.EqualFold(toks[idx], "extended") {
				idx++
			}
			if idx >= len(toks) {
				continue
			}
			action := ""
			switch strings.ToLower(toks[idx]) {
			case "permit":
				action = "accept"
			case "deny":
				action = "drop"
			default:
				addIssue(origin, "unknown_action", fmt.Sprintf("действие %q", toks[idx]))
				continue
			}
			idx++
			if idx >= len(toks) {
				continue
			}
			proto := strings.ToLower(toks[idx])
			idx++
			if proto != "tcp" && proto != "udp" && proto != "icmp" {
				addIssue(origin, "unsupported_protocol",
					fmt.Sprintf("протокол %q не имеет представления в контракте", proto))
				continue
			}
			src, rest, ok := takeAddr(toks[idx:], origin)
			if !ok {
				continue
			}
			dst, rest, ok := takeAddr(rest, origin)
			if !ok {
				continue
			}
			ports := []string{}
			if len(rest) >= 2 && strings.EqualFold(rest[0], "eq") {
				ports = append(ports, rest[1])
				rest = rest[2:]
			} else if len(rest) >= 3 && strings.EqualFold(rest[0], "range") {
				ports = append(ports, rest[1]+"-"+rest[2])
				rest = rest[3:]
			}
			logging := false
			for _, t := range rest {
				if strings.EqualFold(t, "log") {
					logging = true
				}
			}
			svcID := internService(proto, ports)
			m.Rules = append(m.Rules, RefRule{
				Origin: origin, Name: fmt.Sprintf("%s#%d", acl, len(m.Rules)+1),
				Action: action, Enabled: true, Logging: logging,
				Sources:      []string{src},
				Destinations: []string{dst},
				Services:     []string{svcID},
				SrcInterface: aclZone[acl],
			})
			continue
		}

		// Содержимое блока object / object-group.
		if curAddr != nil {
			switch strings.ToLower(toks[0]) {
			case "host":
				if len(toks) >= 2 && isIPv4Value(toks[1]) {
					curAddr.Kind, curAddr.CIDR = RefHost, toks[1]+"/32"
				}
			case "subnet":
				if len(toks) >= 3 {
					if n, ok := maskToPrefix(toks[2]); ok {
						curAddr.Kind, curAddr.CIDR = RefNetwork, toks[1]+"/"+fmt.Sprint(n)
					}
				}
			case "range":
				if len(toks) >= 3 {
					curAddr.Kind, curAddr.From, curAddr.To = RefRange, toks[1], toks[2]
				}
			case "network-object":
				if len(toks) >= 3 && strings.EqualFold(toks[1], "object") {
					curAddr.Members = append(curAddr.Members, toks[2])
				} else if len(toks) >= 3 {
					if n, ok := maskToPrefix(toks[2]); ok {
						id := inlineAddr(RefNetwork, toks[1]+"/"+fmt.Sprint(n), "", "")
						curAddr.Members = append(curAddr.Members, id)
					}
				} else {
					addIssue(origin, "malformed_member", "network-object без аргументов")
				}
			}
			continue
		}
		if curSvc != nil {
			key := strings.ToLower(toks[0])
			if key == "service" || key == "service-object" {
				if len(toks) < 2 {
					continue
				}
				proto := strings.ToLower(toks[1])
				if proto != "tcp" && proto != "udp" && proto != "icmp" {
					addIssue(origin, "unsupported_protocol",
						fmt.Sprintf("протокол сервиса %q вне объёма", proto))
					continue
				}
				ports := []string{}
				for i := 2; i < len(toks); i++ {
					if strings.EqualFold(toks[i], "eq") && i+1 < len(toks) {
						ports = append(ports, toks[i+1])
						i++
					} else if strings.EqualFold(toks[i], "range") && i+2 < len(toks) {
						ports = append(ports, toks[i+1]+"-"+toks[i+2])
						i += 2
					}
				}
				if key == "service-object" {
					curSvc.Members = append(curSvc.Members, internService(proto, ports))
				} else {
					curSvc.Protocol = proto
					curSvc.DstPorts = ports
				}
			}
			continue
		}
	}
	flush()
	return m, nil
}