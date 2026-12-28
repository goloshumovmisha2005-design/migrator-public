// Package synth — детерминированный генератор нейтральных пакетов для проверки
// конвейера миграции.
//
// Принципы:
//   - только стандартная библиотека, без CGO и внешних зависимостей;
//   - детерминизм: один seed даёт побайтово одинаковые файлы, глобальный rand
//     не используется;
//   - адреса только из RFC 5737 (TEST-NET), секретов нет;
//   - контракт соблюдается строго в clean и edge, а сломанные варианты вынесены
//     в broken как явные дефекты со списком в манифесте набора;
//   - манифест набора пишется НЕ внутри каталога пакета, чтобы не засорять
//     вход для LoadDir.
//
// Путь: internal/synth/synth.go
package synth

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	TierClean  = "clean"
	TierEdge   = "edge"
	TierBroken = "broken"
)

var zoneNames = []string{"Trusted", "Untrusted", "DMZ"}

var (
	cidrPool = []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"}
	portPool = []int{80, 443, 53, 8080, 8443, 3389, 25, 110, 1433, 3306}
)

type NetworkMember struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

type NetworkItem struct {
	Key     string          `json:"key"`
	Name    string          `json:"name"`
	Members []NetworkMember `json:"members"`
}

type Service struct {
	Key              string   `json:"key"`
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	SourcePorts      []string `json:"source_ports"`
	DestinationPorts []string `json:"destination_ports"`
}

type Selector struct {
	Any  bool     `json:"any"`
	Refs []string `json:"refs"`
}

type Zone struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type FirewallRule struct {
	Key                  string   `json:"key"`
	Sequence             int      `json:"sequence"`
	Name                 string   `json:"name"`
	Description          string   `json:"description"`
	Action               string   `json:"action"`
	DesiredEnabled       bool     `json:"desired_enabled"`
	Logging              bool     `json:"logging"`
	SourceAddresses      Selector `json:"source_addresses"`
	DestinationAddresses Selector `json:"destination_addresses"`
	Services             Selector `json:"services"`
	SourceZones          []Zone   `json:"source_zones"`
	DestinationZones     []Zone   `json:"destination_zones"`
}

type ReportCounts struct {
	FailedOperations int `json:"failed_operations"`
	Rules            int `json:"rules"`
	Networks         int `json:"networks"`
	NetworkGroups    int `json:"network_groups"`
	Services         int `json:"services"`
}

type ConversionReport struct {
	Status string       `json:"status"`
	Counts ReportCounts `json:"counts"`
}

const (
	StatusReady   = "READY_FOR_MANUAL_MAPPING"
	StatusBlocked = "BLOCKED_BY_CONVERSION_ERRORS"
)

type Package struct {
	Networks []NetworkItem    `json:"-"`
	Services []Service        `json:"-"`
	Rules    []FirewallRule   `json:"-"`
	Report   ConversionReport `json:"-"`
	Defects  []string         `json:"-"`
	Meta     Manifest         `json:"-"`
}

type Manifest struct {
	ID      string       `json:"id"`
	Tier    string       `json:"tier"`
	Seed    int64        `json:"seed"`
	Counts  ReportCounts `json:"counts"`
	Defects []string     `json:"defects"`
	Files   []string     `json:"files"`
	Notes   []string     `json:"notes"`
}

type Options struct {
	ID           string
	Tier         string
	Seed         int64
	AddrCount    int
	GroupCount   int
	ServiceCount int
	RuleCount    int
	BigGroupSize int
}

func (o Options) withDefaults() (Options, error) {
	out := o
	if out.ID == "" {
		out.ID = "synth-" + out.Tier
	}
	switch out.Tier {
	case TierClean, TierEdge, TierBroken:
	default:
		return out, fmt.Errorf("неизвестный тир %q, ожидался clean|edge|broken", out.Tier)
	}
	if out.Seed == 0 {
		out.Seed = 1
	}
	if out.AddrCount < 0 || out.GroupCount < 0 || out.ServiceCount < 0 || out.RuleCount < 0 {
		return out, fmt.Errorf("размеры не могут быть отрицательными")
	}
	if out.AddrCount == 0 {
		out.AddrCount = 8
	}
	if out.GroupCount == 0 {
		out.GroupCount = 3
	}
	if out.ServiceCount == 0 {
		out.ServiceCount = 5
	}
	if out.RuleCount == 0 {
		out.RuleCount = 10
	}
	if out.BigGroupSize <= 0 {
		out.BigGroupSize = 220
	}
	if out.BigGroupSize > 254 {
		out.BigGroupSize = 254
	}
	return out, nil
}

type gen struct {
	rnd    *rand.Rand
	opts   Options
	netSeq int
	grpSeq int
	svcSeq int
	rulSeq int
}

func (g *gen) key(prefix string, seq int) string {
	return fmt.Sprintf("%s%04d", prefix, seq)
}

func (g *gen) pick(pool []string) string {
	return pool[g.rnd.Intn(len(pool))]
}

func (g *gen) sample(pool []string, n int) []string {
	if n <= 0 || len(pool) == 0 {
		return []string{}
	}
	if n > len(pool) {
		n = len(pool)
	}
	idx := g.rnd.Perm(len(pool))[:n]
	sort.Ints(idx)
	out := make([]string, 0, n)
	for _, i := range idx {
		out = append(out, pool[i])
	}
	return out
}

func (g *gen) selector(pool []string) Selector {
	if len(pool) == 0 {
		return Selector{Any: true, Refs: []string{}}
	}
	if g.rnd.Intn(4) == 0 {
		return Selector{Any: true, Refs: []string{}}
	}
	return Selector{Any: false, Refs: g.sample(pool, 1+g.rnd.Intn(3))}
}

func (g *gen) memberCIDR(i int) NetworkMember {
	switch i % 3 {
	case 0:
		return NetworkMember{Type: "cidr", Value: g.pick(cidrPool)}
	case 1:
		return NetworkMember{Type: "cidr", Value: fmt.Sprintf("192.0.2.%d/32", (i%254)+1)}
	default:
		from := 10 + (i % 20)
		return NetworkMember{Type: "range",
			From: fmt.Sprintf("198.51.100.%d", from),
			To:   fmt.Sprintf("198.51.100.%d", from+5)}
	}
}

func (g *gen) networks() []NetworkItem {
	out := make([]NetworkItem, 0, g.opts.AddrCount+g.opts.GroupCount+1)
	for i := 0; i < g.opts.AddrCount; i++ {
		g.netSeq++
		out = append(out, NetworkItem{
			Key:     g.key("n", g.netSeq),
			Name:    fmt.Sprintf("net-%03d", i),
			Members: []NetworkMember{g.memberCIDR(i)},
		})
	}
	singleKeys := make([]string, 0, len(out))
	for _, n := range out {
		singleKeys = append(singleKeys, n.Key)
	}
	for i := 0; i < g.opts.GroupCount; i++ {
		g.grpSeq++
		members := make([]NetworkMember, 0, 3)
		for _, k := range g.sample(singleKeys, 1+g.rnd.Intn(3)) {
			members = append(members, NetworkMember{Type: "ref", Ref: k})
		}
		if len(members) == 0 {
			members = append(members, NetworkMember{Type: "cidr", Value: "192.0.2.1/32"})
		}
		out = append(out, NetworkItem{
			Key:     g.key("g", g.grpSeq),
			Name:    fmt.Sprintf("grp-%03d", i),
			Members: members,
		})
	}
	if g.opts.Tier == TierEdge && g.opts.AddrCount > 0 {
		g.grpSeq++
		members := make([]NetworkMember, 0, g.opts.BigGroupSize)
		for k := 0; k < g.opts.BigGroupSize; k++ {
			members = append(members, NetworkMember{
				Type:  "cidr",
				Value: fmt.Sprintf("192.0.2.%d/32", (k%254)+1),
			})
		}
		out = append(out, NetworkItem{
			Key:     g.key("gbig", g.grpSeq),
			Name:    "big-group",
			Members: members,
		})
	}
	return out
}

func (g *gen) portSpec() string {
	if g.rnd.Intn(4) == 0 {
		lo := 8000 + g.rnd.Intn(100)
		return fmt.Sprintf("%d-%d", lo, lo+100)
	}
	return fmt.Sprintf("%d", portPool[g.rnd.Intn(len(portPool))])
}

func (g *gen) services() []Service {
	protos := []string{"tcp", "udp", "icmp"}
	if g.opts.Tier != TierClean {
		protos = append(protos, "ospf")
	}
	out := make([]Service, 0, g.opts.ServiceCount+1)
	for i := 0; i < g.opts.ServiceCount; i++ {
		g.svcSeq++
		p := protos[g.rnd.Intn(len(protos))]
		s := Service{
			Key:              g.key("s", g.svcSeq),
			Name:             fmt.Sprintf("svc-%03d", i),
			Protocol:         p,
			SourcePorts:      []string{},
			DestinationPorts: []string{},
		}
		if p != "icmp" && p != "ospf" {
			s.DestinationPorts = []string{g.portSpec()}
			if g.rnd.Intn(6) == 0 {
				s.SourcePorts = []string{g.portSpec()}
			}
		}
		out = append(out, s)
	}
	if g.opts.Tier == TierEdge && len(out) > 0 {
		g.svcSeq++
		out = append(out, Service{
			Key:              g.key("s", g.svcSeq),
			Name:             "svc-any-port",
			Protocol:         "tcp",
			SourcePorts:      []string{},
			DestinationPorts: []string{},
		})
	}
	return out
}

func (g *gen) rules(netKeys, svcKeys []string) []FirewallRule {
	out := make([]FirewallRule, 0, g.opts.RuleCount)
	for i := 0; i < g.opts.RuleCount; i++ {
		g.rulSeq++
		srcZone := zoneNames[g.rnd.Intn(len(zoneNames))]
		dstZone := zoneNames[g.rnd.Intn(len(zoneNames))]
		action := "accept"
		if g.rnd.Intn(3) == 0 {
			action = "drop"
		}
		out = append(out, FirewallRule{
			Key:                  g.key("r", g.rulSeq),
			Sequence:             i + 1,
			Name:                 fmt.Sprintf("rule-%03d", i),
			Description:          fmt.Sprintf("synthetic rule %d for %s tier", i, g.opts.Tier),
			Action:               action,
			DesiredEnabled:       false,
			Logging:              g.rnd.Intn(2) == 0,
			SourceAddresses:      g.selector(netKeys),
			DestinationAddresses: g.selector(netKeys),
			Services:             g.selector(svcKeys),
			SourceZones:          []Zone{{Source: srcZone, Target: srcZone}},
			DestinationZones:     []Zone{{Source: dstZone, Target: dstZone}},
		})
	}
	return out
}

var brokenDefects = []string{
	"failed_ops_nonzero",
	"counts_rules_mismatch",
	"counts_networks_mismatch",
	"duplicate_key",
	"duplicate_name",
	"control_char_name",
	"ghost_ref",
	"duplicate_refs",
	"sequence_gap",
	"action_deny",
	"desired_enabled_with_drop",
	"ipv6_member",
	"ospf_with_ports",
	"port_out_of_range",
	"empty_zone_target",
	"empty_refs_not_any",
}

func applyBroken(g *gen, p *Package) {
	perm := g.rnd.Perm(len(brokenDefects))
	take := 4 + g.rnd.Intn(5)
	chosen := make([]string, 0, take)
	for _, i := range perm[:take] {
		chosen = append(chosen, brokenDefects[i])
	}
	sort.Strings(chosen)
	for _, d := range chosen {
		switch d {
		case "failed_ops_nonzero":
			p.Report.Counts.FailedOperations = 1
			p.Report.Status = StatusBlocked
		case "counts_rules_mismatch":
			p.Report.Counts.Rules = len(p.Rules) + 1
		case "counts_networks_mismatch":
			p.Report.Counts.Networks = p.Report.Counts.Networks + 1
		case "duplicate_key":
			if len(p.Networks) > 1 {
				p.Networks[1].Key = p.Networks[0].Key
			}
		case "duplicate_name":
			if len(p.Services) > 1 {
				p.Services[1].Name = p.Services[0].Name
			}
		case "control_char_name":
			if len(p.Networks) > 0 {
				p.Networks[0].Name = "bad\x00name"
			}
		case "ghost_ref":
			if len(p.Rules) > 0 {
				p.Rules[0].SourceAddresses = Selector{Any: false, Refs: []string{"ghost-key"}}
			}
		case "duplicate_refs":
			if len(p.Rules) > 1 && len(p.Networks) > 0 {
				k := p.Networks[0].Key
				p.Rules[1].DestinationAddresses = Selector{Any: false, Refs: []string{k, k}}
			}
		case "sequence_gap":
			if len(p.Rules) > 1 {
				p.Rules[1].Sequence = p.Rules[0].Sequence
			}
		case "action_deny":
			if len(p.Rules) > 0 {
				p.Rules[0].Action = "deny"
			}
		case "desired_enabled_with_drop":
			if len(p.Rules) > 0 {
				p.Rules[0].Action = "drop"
				p.Rules[0].DesiredEnabled = true
			}
		case "ipv6_member":
			if len(p.Networks) > 0 && len(p.Networks[0].Members) > 0 {
				p.Networks[0].Members[0] = NetworkMember{Type: "cidr", Value: "2001:db8::/32"}
			}
		case "ospf_with_ports":
			g.svcSeq++
			p.Services = append(p.Services, Service{
				Key:              g.key("s", g.svcSeq),
				Name:             "svc-ospf-bad",
				Protocol:         "ospf",
				SourcePorts:      []string{},
				DestinationPorts: []string{"80"},
			})
		case "port_out_of_range":
			if len(p.Services) > 0 {
				p.Services[0].DestinationPorts = []string{"70000"}
			}
		case "empty_zone_target":
			if len(p.Rules) > 0 && len(p.Rules[0].SourceZones) > 0 {
				p.Rules[0].SourceZones[0].Target = ""
			}
		case "empty_refs_not_any":
			if len(p.Rules) > 2 {
				p.Rules[2].Services = Selector{Any: false, Refs: []string{}}
			}
		}
	}
	p.Defects = chosen
}

func Generate(opts Options) (Package, error) {
	o, err := opts.withDefaults()
	if err != nil {
		return Package{}, err
	}
	g := &gen{rnd: rand.New(rand.NewSource(o.Seed)), opts: o}
	nets := g.networks()
	svcs := g.services()
	netKeys := make([]string, 0, len(nets))
	single, groups := 0, 0
	for _, n := range nets {
		netKeys = append(netKeys, n.Key)
		if strings.HasPrefix(n.Key, "n") {
			single++
		} else {
			groups++
		}
	}
	svcKeys := make([]string, 0, len(svcs))
	for _, s := range svcs {
		svcKeys = append(svcKeys, s.Key)
	}
	rules := g.rules(netKeys, svcKeys)
	p := Package{
		Networks: nets,
		Services: svcs,
		Rules:    rules,
		Report: ConversionReport{
			Status: StatusReady,
			Counts: ReportCounts{
				FailedOperations: 0,
				Rules:            len(rules),
				Networks:         single,
				NetworkGroups:    groups,
				Services:         len(svcs),
			},
		},
		Meta: Manifest{
			ID:    o.ID,
			Tier:  o.Tier,
			Seed:  o.Seed,
			Files: []string{"network_lists.json", "services.json", "firewall_rules.json", "conversion_report.json"},
		},
	}
	if o.Tier == TierBroken {
		applyBroken(g, &p)
		p.Meta.Notes = append(p.Meta.Notes,
			"набор намеренно не соответствует контракту, используется для проверки гейтов")
	}
	p.Meta.Counts = p.Report.Counts
	p.Meta.Defects = p.Defects
	return p, nil
}

func (p *Package) ValidateSelf() []string {
	var v []string
	add := func(format string, args ...any) { v = append(v, fmt.Sprintf(format, args...)) }

	keys := make(map[string]bool)
	names := make(map[string]bool)
	for i, n := range p.Networks {
		if n.Key == "" {
			add("networks[%d]: пустой ключ", i)
		}
		if keys[n.Key] {
			add("duplicate_key: сети повторяют ключ %q", n.Key)
		}
		keys[n.Key] = true
		if strings.TrimSpace(n.Name) == "" {
			add("networks[%d]: пустое имя", i)
		}
		if names["net:"+n.Name] {
			add("duplicate_name: сети повторяют имя %q", n.Name)
		}
		names["net:"+n.Name] = true
		if anyControl(n.Name) {
			add("control_char_name: имя %q содержит управляющие символы", n.Name)
		}
		if len(n.Members) == 0 {
			add("networks[%d]: пустой список членов", i)
		}
		for j, m := range n.Members {
			switch m.Type {
			case "cidr":
				if m.Value == "" {
					add("networks[%d].members[%d]: cidr без value", i, j)
				}
				if !isIPv4Net(m.Value) {
					add("ipv6_member: %q не IPv4-подсеть", m.Value)
				}
			case "range":
				if m.From == "" || m.To == "" {
					add("networks[%d].members[%d]: range без from/to", i, j)
				}
			case "ref":
				if m.Ref == "" {
					add("networks[%d].members[%d]: ref без ключа", i, j)
				}
			default:
				add("networks[%d].members[%d]: неизвестный тип %q", i, j, m.Type)
			}
		}
	}

	svcKeys := make(map[string]bool)
	svcNames := make(map[string]bool)
	for i, s := range p.Services {
		if s.Key == "" {
			add("services[%d]: пустой ключ", i)
		}
		if keys[s.Key] {
			add("duplicate_key: сервис повторяет ключ сети %q", s.Key)
		}
		keys[s.Key] = true
		svcKeys[s.Key] = true
		if svcNames[s.Name] {
			add("duplicate_name: сервисы повторяют имя %q", s.Name)
		}
		svcNames[s.Name] = true
		switch s.Protocol {
		case "tcp", "udp":
		case "icmp", "ospf":
			if len(s.SourcePorts) > 0 || len(s.DestinationPorts) > 0 {
				add("ospf_with_ports: протокол %s не может иметь порты", s.Protocol)
			}
		default:
			add("services[%d]: неизвестный протокол %q", i, s.Protocol)
		}
		for _, spec := range append(append([]string{}, s.SourcePorts...), s.DestinationPorts...) {
			if !validPortSpec(spec) {
				add("port_out_of_range: некорректная спецификация порта %q", spec)
			}
		}
	}

	for i, r := range p.Rules {
		if r.Key == "" {
			add("rules[%d]: пустой ключ", i)
		}
		if keys[r.Key] {
			add("duplicate_key: правило повторяет ключ %q", r.Key)
		}
		keys[r.Key] = true
		if r.Sequence != i+1 {
			add("sequence_gap: rules[%d].sequence=%d, ожидалось %d", i, r.Sequence, i+1)
		}
		if r.Action != "accept" && r.Action != "drop" {
			add("action_deny: неизвестное действие %q, допускаются accept|drop", r.Action)
		}
		if r.DesiredEnabled && r.Action == "drop" {
			add("desired_enabled_with_drop: drop не может быть desired_enabled")
		}
		v = append(v, checkSelector("source_addresses", i, r.SourceAddresses, keys, svcKeys, add)...)
		v = append(v, checkSelector("destination_addresses", i, r.DestinationAddresses, keys, svcKeys, add)...)
		v = append(v, checkSelector("services", i, r.Services, keys, svcKeys, add)...)
		if len(r.SourceZones) == 0 || len(r.DestinationZones) == 0 {
			add("rules[%d]: пустые зоны", i)
		}
		for _, z := range append(append([]Zone{}, r.SourceZones...), r.DestinationZones...) {
			if z.Source == "" || z.Target == "" {
				add("empty_zone_target: зона без сопоставления: %+v", z)
			}
		}
	}

	// ИСПРАВЛЕНИЕ: было "single, groups = 0, 0" (присваивание необъявленным),
	// стало "single, groups := 0, 0" (объявление).
	single, groups := 0, 0
	for _, n := range p.Networks {
		if strings.HasPrefix(n.Key, "n") {
			single++
		} else {
			groups++
		}
	}
	if p.Report.Counts.Rules != len(p.Rules) {
		add("counts_rules_mismatch: отчёт %d, факт %d", p.Report.Counts.Rules, len(p.Rules))
	}
	if p.Report.Counts.Networks != single {
		add("counts_networks_mismatch: отчёт %d, факт %d", p.Report.Counts.Networks, single)
	}
	if p.Report.Counts.NetworkGroups != groups {
		add("counts_networks_mismatch: группы в отчёте %d, факт %d", p.Report.Counts.NetworkGroups, groups)
	}
	if p.Report.Counts.Services != len(p.Services) {
		add("counts_networks_mismatch: сервисы в отчёте %d, факт %d", p.Report.Counts.Services, len(p.Services))
	}
	if p.Report.Counts.FailedOperations != 0 {
		add("failed_ops_nonzero: failed_operations=%d", p.Report.Counts.FailedOperations)
	}
	if p.Report.Status != StatusReady {
		add("failed_ops_nonzero: статус %q, ожидался %s", p.Report.Status, StatusReady)
	}
	return v
}

func checkSelector(field string, i int, sel Selector, allKeys, svcKeys map[string]bool,
	add func(string, ...any)) []string {
	var v []string
	if sel.Any {
		if len(sel.Refs) > 0 {
			v = append(v, fmt.Sprintf("rules[%d].%s: any вместе с refs", i, field))
		}
		return v
	}
	if len(sel.Refs) == 0 {
		v = append(v, fmt.Sprintf("empty_refs_not_any: rules[%d].%s пустой список не any", i, field))
		return v
	}
	seen := make(map[string]bool)
	pool := allKeys
	if field == "services" {
		pool = svcKeys
	}
	for _, ref := range sel.Refs {
		if seen[ref] {
			v = append(v, fmt.Sprintf("duplicate_refs: rules[%d].%s повторяет %q", i, field, ref))
		}
		seen[ref] = true
		if !pool[ref] {
			v = append(v, fmt.Sprintf("ghost_ref: rules[%d].%s ссылается на несуществующий %q", i, field, ref))
		}
	}
	return v
}

func anyControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isIPv4Net(s string) bool {
	i := strings.IndexByte(s, '/')
	host := s
	if i >= 0 {
		host = s[:i]
		if len(host) == 0 {
			return false
		}
		p := 0
		for _, c := range s[i+1:] {
			if c < '0' || c > '9' {
				return false
			}
			p = p*10 + int(c-'0')
			if p > 32 {
				return false
			}
		}
	}
	octs, parts := 0, strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 3 {
			return false
		}
		n := 0
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
			n = n*10 + int(c-'0')
		}
		if n > 255 {
			return false
		}
		octs++
	}
	return octs == 4
}

func validPortSpec(spec string) bool {
	if spec == "" {
		return false
	}
	if i := strings.IndexByte(spec, '-'); i >= 0 {
		lo, ok1 := atoi(spec[:i])
		hi, ok2 := atoi(spec[i+1:])
		return ok1 && ok2 && lo >= 1 && hi <= 65535 && lo <= hi
	}
	n, ok := atoi(spec)
	return ok && n >= 1 && n <= 65535
}

func atoi(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
		if n > 65535 {
			return 0, false
		}
	}
	return n, true
}

func (p Package) Write(dir, manifestPath string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("создание каталога %s: %w", dir, err)
	}
	items := []struct {
		name string
		data any
	}{
		{"network_lists.json", p.Networks},
		{"services.json", p.Services},
		{"firewall_rules.json", p.Rules},
		{"conversion_report.json", p.Report},
	}
	for _, it := range items {
		if err := writeJSON(filepath.Join(dir, it.name), it.data); err != nil {
			return err
		}
	}
	if manifestPath != "" {
		if err := writeJSON(manifestPath, p.Meta); err != nil {
			return err
		}
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("сериализация %s: %w", path, err)
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return fmt.Errorf("запись %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("фиксация %s: %w", path, err)
	}
	return nil
}