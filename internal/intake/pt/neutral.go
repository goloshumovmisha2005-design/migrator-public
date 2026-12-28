// Package pt — чтение нейтрального пакета и построение ir.Package.
// Сеть не трогает, про Ideco не знает.
//
// Нейтральный пакет — граница доверия между недетерминированной верхней
// частью и детерминированной нижней. Все проверки контракта выполняются
// в LoadDir, до построения IR, как это делает prepare() в референсах.
//
// Путь: internal/intake/pt/neutral.go
package pt

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"migrator-go/internal/ir"
)

const ReportStatusReady = "READY_FOR_MANUAL_MAPPING"

const (
	ActionAccept = "accept"
	ActionDrop   = "drop"

	MemberCIDR  = "cidr"
	MemberRange = "range"
	MemberRef   = "ref"

	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoICMP = "icmp"
	ProtoOSPF = "ospf"
	ProtoBoth = "tcp_or_udp"
)

var memberTypes = map[string]bool{MemberCIDR: true, MemberRange: true, MemberRef: true}

var protocols = map[string]bool{
	ProtoTCP: true, ProtoUDP: true, ProtoICMP: true, ProtoOSPF: true, ProtoBoth: true,
}

var noPortProtocols = map[string]bool{ProtoICMP: true, ProtoOSPF: true}

type Member struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
	Ref   string `json:"ref,omitempty"`
}

type NetworkList struct {
	Key     string   `json:"key"`
	Name    string   `json:"name"`
	Members []Member `json:"members"`
}

type Service struct {
	Key              string   `json:"key"`
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	SourcePorts      []string `json:"source_ports"`
	DestinationPorts []string `json:"destination_ports"`
}

type Selection struct {
	Any  bool     `json:"any"`
	Refs []string `json:"refs"`
}

type ZoneRef struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

type FirewallRule struct {
	Key                  string    `json:"key"`
	Sequence             int       `json:"sequence"`
	Name                 string    `json:"name"`
	Description          string    `json:"description"`
	Action               string    `json:"action"`
	DesiredEnabled       bool      `json:"desired_enabled"`
	Logging              bool      `json:"logging"`
	SourceAddresses      Selection `json:"source_addresses"`
	DestinationAddresses Selection `json:"destination_addresses"`
	Services             Selection `json:"services"`
	SourceZones          []ZoneRef `json:"source_zones"`
	DestinationZones     []ZoneRef `json:"destination_zones"`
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

type Neutral struct {
	NetworkLists []NetworkList    `json:"network_lists"`
	Services     []Service        `json:"services"`
	Rules        []FirewallRule   `json:"firewall_rules"`
	Report       ConversionReport `json:"conversion_report"`
}

// LoadDir читает четыре файла пакета и валидирует контракт.
func LoadDir(dir string) (Neutral, error) {
	var n Neutral
	if err := readJSON(filepath.Join(dir, "network_lists.json"), &n.NetworkLists); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "services.json"), &n.Services); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "firewall_rules.json"), &n.Rules); err != nil {
		return n, err
	}
	if err := readJSON(filepath.Join(dir, "conversion_report.json"), &n.Report); err != nil {
		return n, err
	}
	if err := n.Validate(); err != nil {
		return Neutral{}, err
	}
	return n, nil
}

func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("neutral: %w", err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("neutral: %s не разобран: %w", filepath.Base(path), err)
	}
	return nil
}

// CheckReport проверяет только отчёт конвертации: статус, failed_operations
// и согласованность счётчиков. Сохранена как публичный метод: её вызывает
// cmd/migrator. Полная проверка контракта — Validate.
func (n Neutral) CheckReport() error {
	return n.checkReport()
}

// Validate проверяет контракт нейтрального пакета целиком.
func (n Neutral) Validate() error {
	if err := n.checkReport(); err != nil {
		return err
	}
	if err := n.checkKeysAndNames(); err != nil {
		return err
	}
	for i, nl := range n.NetworkLists {
		if err := checkNetworkList(nl); err != nil {
			return fmt.Errorf("neutral: network_lists[%d] %s: %w", i, nl.Key, err)
		}
	}
	for i, s := range n.Services {
		if err := checkService(s); err != nil {
			return fmt.Errorf("neutral: services[%d] %s: %w", i, s.Key, err)
		}
	}
	for i, r := range n.Rules {
		if err := checkRule(r, i); err != nil {
			return fmt.Errorf("neutral: firewall_rules[%d] %s: %w", i, r.Key, err)
		}
	}
	return n.checkRefs()
}

func (n Neutral) checkReport() error {
	if n.Report.Status != ReportStatusReady {
		return fmt.Errorf("neutral: статус отчёта %q, ожидался %q", n.Report.Status, ReportStatusReady)
	}
	if n.Report.Counts.FailedOperations != 0 {
		return fmt.Errorf("neutral: conversion_report содержит %d ошибочных операций",
			n.Report.Counts.FailedOperations)
	}
	if len(n.Rules) != n.Report.Counts.Rules {
		return fmt.Errorf("neutral: правил в файле %d, в отчёте %d", len(n.Rules), n.Report.Counts.Rules)
	}
	networks, groups := 0, 0
	for _, nl := range n.NetworkLists {
		if allRefs(nl.Members) {
			groups++
		} else {
			networks++
		}
	}
	if networks != n.Report.Counts.Networks {
		return fmt.Errorf("neutral: сетей в файле %d, в отчёте %d", networks, n.Report.Counts.Networks)
	}
	if groups != n.Report.Counts.NetworkGroups {
		return fmt.Errorf("neutral: групп в файле %d, в отчёте %d", groups, n.Report.Counts.NetworkGroups)
	}
	if len(n.Services) != n.Report.Counts.Services {
		return fmt.Errorf("neutral: сервисов в файле %d, в отчёте %d", len(n.Services), n.Report.Counts.Services)
	}
	return nil
}

func (n Neutral) checkKeysAndNames() error {
	keys := make(map[string]string, len(n.NetworkLists)+len(n.Services)+len(n.Rules))
	add := func(kind, key string) error {
		if key == "" {
			return fmt.Errorf("neutral: %s с пустым ключом", kind)
		}
		if prev, ok := keys[key]; ok {
			return fmt.Errorf("neutral: повторный ключ %q в %s и %s", key, prev, kind)
		}
		keys[key] = kind
		return nil
	}

	names := make(map[string]bool, len(n.NetworkLists)+len(n.Services))
	for _, nl := range n.NetworkLists {
		if err := add("network_lists", nl.Key); err != nil {
			return err
		}
		if err := checkName(nl.Name); err != nil {
			return fmt.Errorf("neutral: network_lists %s: %w", nl.Key, err)
		}
		id := "ip-list:" + nl.Name
		if names[id] {
			return fmt.Errorf("neutral: коллизия имён однотипных объектов %q", nl.Name)
		}
		names[id] = true
	}
	for _, s := range n.Services {
		if err := add("services", s.Key); err != nil {
			return err
		}
		if err := checkName(s.Name); err != nil {
			return fmt.Errorf("neutral: services %s: %w", s.Key, err)
		}
		id := "service:" + s.Name
		if names[id] {
			return fmt.Errorf("neutral: коллизия имён однотипных объектов %q", s.Name)
		}
		names[id] = true
	}

	ruleNames := make(map[string]bool, len(n.Rules))
	for _, r := range n.Rules {
		if err := add("firewall_rules", r.Key); err != nil {
			return err
		}
		if err := checkName(r.Name); err != nil {
			return fmt.Errorf("neutral: firewall_rules %s: %w", r.Key, err)
		}
		if ruleNames[r.Name] {
			return fmt.Errorf("neutral: повторное имя правила %q", r.Name)
		}
		ruleNames[r.Name] = true
	}
	return nil
}

func checkName(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("пустое имя объекта")
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("имя %q содержит управляющий символ U+%04X", name, c)
		}
	}
	return nil
}

func checkNetworkList(nl NetworkList) error {
	if len(nl.Members) == 0 {
		return fmt.Errorf("пустой список членов")
	}
	for i, m := range nl.Members {
		if !memberTypes[m.Type] {
			return fmt.Errorf("members[%d]: неизвестный тип %q", i, m.Type)
		}
		switch m.Type {
		case MemberRef:
			if m.Ref == "" {
				return fmt.Errorf("members[%d]: ref без ключа", i)
			}
		default:
			if _, err := memberToValue(m); err != nil {
				return fmt.Errorf("members[%d]: %w", i, err)
			}
		}
	}
	if allRefs(nl.Members) {
		seen := make(map[string]bool, len(nl.Members))
		for i, m := range nl.Members {
			if seen[m.Ref] {
				return fmt.Errorf("members[%d]: повтор ссылки %q", i, m.Ref)
			}
			seen[m.Ref] = true
		}
	}
	return nil
}

func checkService(s Service) error {
	p := strings.ToLower(s.Protocol)
	if !protocols[p] {
		return fmt.Errorf("неизвестный протокол %q", s.Protocol)
	}
	if noPortProtocols[p] && (len(s.SourcePorts) > 0 || len(s.DestinationPorts) > 0) {
		return fmt.Errorf("протокол %s не может иметь порты", p)
	}
	if _, err := parsePorts(s.SourcePorts); err != nil {
		return fmt.Errorf("source_ports: %w", err)
	}
	if _, err := parsePorts(s.DestinationPorts); err != nil {
		return fmt.Errorf("destination_ports: %w", err)
	}
	return nil
}

func checkRule(r FirewallRule, i int) error {
	if r.Sequence != i+1 {
		return fmt.Errorf("sequence=%d, ожидалось %d: нарушена исходная последовательность",
			r.Sequence, i+1)
	}
	a := strings.ToLower(r.Action)
	if a != ActionAccept && a != ActionDrop {
		return fmt.Errorf("неизвестное действие %q, контракт допускает только accept|drop", r.Action)
	}
	if r.DesiredEnabled && a == ActionDrop {
		return fmt.Errorf("drop не может быть desired_enabled по политике миграции")
	}
	for _, f := range []struct {
		name string
		sel  Selection
	}{
		{"source_addresses", r.SourceAddresses},
		{"destination_addresses", r.DestinationAddresses},
		{"services", r.Services},
	} {
		if err := checkSelection(f.name, f.sel); err != nil {
			return err
		}
	}
	if err := checkZones("source_zones", r.SourceZones); err != nil {
		return err
	}
	return checkZones("destination_zones", r.DestinationZones)
}

func checkSelection(field string, sel Selection) error {
	if sel.Any {
		if len(sel.Refs) > 0 {
			return fmt.Errorf("%s: any вместе с refs", field)
		}
		return nil
	}
	if len(sel.Refs) == 0 {
		return fmt.Errorf("%s: пустой список refs при any=false может расширить доступ", field)
	}
	seen := make(map[string]bool, len(sel.Refs))
	for _, ref := range sel.Refs {
		if ref == "" {
			return fmt.Errorf("%s: пустая ссылка в refs", field)
		}
		if seen[ref] {
			return fmt.Errorf("%s: повтор ссылки %q", field, ref)
		}
		seen[ref] = true
	}
	return nil
}

func checkZones(field string, zs []ZoneRef) error {
	if len(zs) == 0 {
		return fmt.Errorf("%s: пустое условие зон", field)
	}
	for i, z := range zs {
		if z.Source == "" {
			return fmt.Errorf("%s[%d]: пустое имя зоны", field, i)
		}
		if z.Target == "" {
			return fmt.Errorf("%s[%d]: зона %q не сопоставлена (пустой target)", field, i, z.Source)
		}
	}
	return nil
}

func (n Neutral) checkRefs() error {
	objKeys := make(map[string]bool, len(n.NetworkLists))
	for _, nl := range n.NetworkLists {
		objKeys[nl.Key] = true
	}
	svcKeys := make(map[string]bool, len(n.Services))
	for _, s := range n.Services {
		svcKeys[s.Key] = true
	}
	for _, r := range n.Rules {
		for _, f := range []struct {
			name string
			sel  Selection
			pool map[string]bool
		}{
			{"source_addresses", r.SourceAddresses, objKeys},
			{"destination_addresses", r.DestinationAddresses, objKeys},
			{"services", r.Services, svcKeys},
		} {
			if f.sel.Any {
				continue
			}
			var missing []string
			for _, ref := range f.sel.Refs {
				if !f.pool[ref] {
					missing = append(missing, ref)
				}
			}
			if len(missing) > 0 {
				return fmt.Errorf("neutral: правило %s, %s: ссылки отсутствуют %v",
					r.Key, f.name, missing)
			}
		}
	}
	return nil
}

// ToIR строит ir.Package. Валидация вызывается повторно: пакет мог быть
// собран в памяти без LoadDir.
func (n Neutral) ToIR() (ir.Package, error) {
	if err := n.Validate(); err != nil {
		return ir.Package{}, err
	}
	pkg := ir.Package{Source: "pt-ngfw-neutral-package"}
	for _, nl := range n.NetworkLists {
		objs, err := networkListToObjects(nl)
		if err != nil {
			return ir.Package{}, fmt.Errorf("neutral: %s: %w", nl.Key, err)
		}
		pkg.Objects = append(pkg.Objects, objs...)
	}
	for _, s := range n.Services {
		svc, err := serviceToIR(s)
		if err != nil {
			return ir.Package{}, fmt.Errorf("neutral: %s: %w", s.Key, err)
		}
		pkg.Services = append(pkg.Services, svc)
	}
	for _, r := range n.Rules {
		rule, err := ruleToIR(r)
		if err != nil {
			return ir.Package{}, fmt.Errorf("neutral: %s: %w", r.Key, err)
		}
		pkg.Rules = append(pkg.Rules, rule)
	}
	return pkg, nil
}

func networkListToObjects(nl NetworkList) ([]ir.Object, error) {
	if len(nl.Members) == 0 {
		return nil, fmt.Errorf("список без элементов")
	}
	if allRefs(nl.Members) {
		members := make([]string, 0, len(nl.Members))
		for _, m := range nl.Members {
			members = append(members, m.Ref)
		}
		return []ir.Object{{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectGroup, Members: members}}, nil
	}
	if len(nl.Members) == 1 {
		v, err := memberToValue(nl.Members[0])
		if err != nil {
			return nil, err
		}
		return []ir.Object{{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectSingle, Value: v}}, nil
	}
	var out []ir.Object
	members := make([]string, 0, len(nl.Members))
	for i, m := range nl.Members {
		if m.Type == MemberRef {
			members = append(members, m.Ref)
			continue
		}
		v, err := memberToValue(m)
		if err != nil {
			return nil, fmt.Errorf("members[%d]: %w", i, err)
		}
		leafKey := fmt.Sprintf("%s#%d", nl.Key, i)
		out = append(out, ir.Object{Key: leafKey, Name: fmt.Sprintf("%s-%d", nl.Name, i),
			Kind: ir.ObjectSingle, Value: v})
		members = append(members, leafKey)
	}
	out = append(out, ir.Object{Key: nl.Key, Name: nl.Name, Kind: ir.ObjectGroup, Members: members})
	return out, nil
}

func allRefs(ms []Member) bool {
	if len(ms) == 0 {
		return false
	}
	for _, m := range ms {
		if m.Type != MemberRef {
			return false
		}
	}
	return true
}

// memberToValue разбирает адрес через net/netip.
// Отклонение от референса сохранено намеренно: /32 остаётся cidr, чтобы не
// ломать побайтовую сверку уже собранного плана.
func memberToValue(m Member) (ir.AddressValue, error) {
	switch m.Type {
	case MemberCIDR:
		if m.Value == "" {
			return ir.AddressValue{}, fmt.Errorf("cidr без value")
		}
		if strings.Contains(m.Value, "/") {
			p, err := netip.ParsePrefix(m.Value)
			if err != nil {
				return ir.AddressValue{}, fmt.Errorf("некорректная подсеть %q: %w", m.Value, err)
			}
			if !p.Addr().Is4() {
				return ir.AddressValue{}, fmt.Errorf("cidr %q не IPv4: IPv6 требует отдельного преобразования", m.Value)
			}
			return ir.AddressValue{Kind: "cidr", CIDR: m.Value}, nil
		}
		a, err := netip.ParseAddr(m.Value)
		if err != nil {
			return ir.AddressValue{}, fmt.Errorf("некорректный адрес %q: %w", m.Value, err)
		}
		if !a.Is4() {
			return ir.AddressValue{}, fmt.Errorf("адрес %q не IPv4", m.Value)
		}
		return ir.AddressValue{Kind: "ip", IP: m.Value}, nil
	case MemberRange:
		if m.From == "" || m.To == "" {
			return ir.AddressValue{}, fmt.Errorf("range без from/to")
		}
		from, err := netip.ParseAddr(m.From)
		if err != nil {
			return ir.AddressValue{}, fmt.Errorf("range from %q: %w", m.From, err)
		}
		to, err := netip.ParseAddr(m.To)
		if err != nil {
			return ir.AddressValue{}, fmt.Errorf("range to %q: %w", m.To, err)
		}
		if !from.Is4() || !to.Is4() {
			return ir.AddressValue{}, fmt.Errorf("range %q-%q не IPv4", m.From, m.To)
		}
		if from.Compare(to) > 0 {
			return ir.AddressValue{}, fmt.Errorf("range перевёрнут: %q > %q", m.From, m.To)
		}
		return ir.AddressValue{Kind: "range", From: m.From, To: m.To}, nil
	default:
		return ir.AddressValue{}, fmt.Errorf("неизвестный type элемента %q", m.Type)
	}
}

func serviceToIR(s Service) (ir.Service, error) {
	proto, err := protocolToIR(s.Protocol)
	if err != nil {
		return ir.Service{}, err
	}
	src, err := parsePorts(s.SourcePorts)
	if err != nil {
		return ir.Service{}, fmt.Errorf("source_ports: %w", err)
	}
	dst, err := parsePorts(s.DestinationPorts)
	if err != nil {
		return ir.Service{}, fmt.Errorf("destination_ports: %w", err)
	}
	return ir.Service{Key: s.Key, Name: s.Name, Protocol: proto,
		SourcePorts: src, DestPorts: dst, NoPorts: len(src) == 0 && len(dst) == 0}, nil
}

func protocolToIR(p string) (ir.Protocol, error) {
	switch strings.ToLower(p) {
	case ProtoTCP:
		return ir.ProtoTCP, nil
	case ProtoUDP:
		return ir.ProtoUDP, nil
	case ProtoICMP:
		return ir.ProtoICMP, nil
	case ProtoOSPF:
		return ir.ProtoOSPF, nil
	case ProtoBoth:
		return ir.ProtoTCPorUDP, nil
	default:
		return "", fmt.Errorf("неизвестный протокол %q", p)
	}
}

func parsePorts(in []string) ([]ir.Port, error) {
	var out []ir.Port
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" || strings.EqualFold(s, "any") {
			continue
		}
		if i := strings.Index(s, "-"); i > 0 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(s[:i]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(s[i+1:]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("некорректный диапазон %q", raw)
			}
			if lo > hi || lo < 1 || hi > 65535 {
				return nil, fmt.Errorf("некорректный диапазон %q", raw)
			}
			out = append(out, ir.Port{Kind: "range", Start: lo, End: hi})
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("некорректный порт %q", raw)
		}
		out = append(out, ir.Port{Kind: "single", Start: n})
	}
	return out, nil
}

func ruleToIR(r FirewallRule) (ir.Rule, error) {
	action, err := actionToIR(r.Action)
	if err != nil {
		return ir.Rule{}, err
	}
	return ir.Rule{
		Key: r.Key, Sequence: r.Sequence, Name: r.Name, Description: r.Description,
		Action: action, DesiredEnabled: r.DesiredEnabled, Logging: r.Logging,
		SourceZones: zonesToIR(r.SourceZones), DestZones: zonesToIR(r.DestinationZones),
		SourceAddrs: selToIR(r.SourceAddresses), DestAddrs: selToIR(r.DestinationAddresses),
		Services: selToIR(r.Services),
	}, nil
}

// actionToIR принимает только канонические значения контракта accept|drop.
func actionToIR(a string) (ir.Action, error) {
	switch strings.ToLower(a) {
	case ActionAccept:
		return ir.ActionAccept, nil
	case ActionDrop:
		return ir.ActionDrop, nil
	default:
		return "", fmt.Errorf("неизвестное действие %q, контракт допускает accept|drop", a)
	}
}

func zonesToIR(zs []ZoneRef) []ir.Zone {
	out := make([]ir.Zone, 0, len(zs))
	for _, z := range zs {
		out = append(out, ir.Zone{Source: z.Source, Target: z.Target})
	}
	return out
}

func selToIR(s Selection) ir.Selection {
	return ir.Selection{Any: s.Any, Refs: append([]string(nil), s.Refs...)}
}