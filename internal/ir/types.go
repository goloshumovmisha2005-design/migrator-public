// Package ir — промежуточное представление конфигурации NGFW.
// Вендор-независимый: парсеры (PAN-OS, Check Point, PT) пишут сюда,
// генераторы целевых планов (Ideco, PT, UserGate) читают отсюда.
//
// Путь: internal/ir/types.go
package ir

// Package — один пакет миграции (один прогон).
type Package struct {
	Source   string           `json:"source"`   // pt-ngfw-api-manifest-v1 / palo-panos-10.2 / ...
	Objects  []Object         `json:"objects"`
	Services []Service        `json:"services"`
	Rules    []Rule           `json:"rules"`
	Skipped  []SkippedItem    `json:"skipped"`
}

// Object — адресный объект или группа.
type Object struct {
	Key      string        `json:"key"`
	Name     string        `json:"name"`
	Comment  string        `json:"comment"`
	Kind     ObjectKind    `json:"kind"`
	Value    AddressValue  `json:"value,omitempty"`     // только для одиночных
	Members  []string      `json:"members,omitempty"`   // ключи других Object для group
}

type ObjectKind string

const (
	ObjectSingle   ObjectKind = "single"   // ip | cidr | range | fqdn
	ObjectGroup    ObjectKind = "group"
)

type AddressValue struct {
	Kind  string `json:"kind"`            // "ip", "cidr", "range", "fqdn"
	IP    string `json:"ip,omitempty"`    // для ip
	CIDR  string `json:"cidr,omitempty"`  // для cidr (строго /32 -> ip)
	From  string `json:"from,omitempty"`  // для range
	To    string `json:"to,omitempty"`
	FQDN  string `json:"fqdn,omitempty"`
}

// Service — сервис с портами.
type Service struct {
	Key        string     `json:"key"`
	Name       string     `json:"name"`
	Protocol   Protocol   `json:"protocol"`   // tcp | udp | icmp | tcp_or_udp
	SourcePorts  []Port   `json:"source_ports,omitempty"`
	DestPorts    []Port   `json:"dest_ports,omitempty"`
	NoPorts      bool     `json:"no_ports,omitempty"`
}

type Protocol string

const (
	ProtoTCP       Protocol = "tcp"
	ProtoUDP       Protocol = "udp"
	ProtoICMP      Protocol = "icmp"
	ProtoTCPorUDP  Protocol = "tcp_or_udp"
	ProtoOSPF      Protocol = "ospf"   // не мигрируется
)

type Port struct {
	Kind  string `json:"kind"`   // "single", "range"
	Start int    `json:"start"`
	End   int    `json:"end,omitempty"` // для range
}

// Rule — правило межсетевого экрана.
type Rule struct {
	Key            string    `json:"key"`
	Sequence       int       `json:"sequence"`
	Name           string    `json:"name"`
	Description    string    `json:"description"`
	Action         Action    `json:"action"`
	DesiredEnabled bool      `json:"desired_enabled"`
	Logging        bool      `json:"logging"`
	SourceZones    []Zone    `json:"source_zones"`
	DestZones      []Zone    `json:"destination_zones"`
	SourceAddrs    Selection `json:"source_addresses"`
	DestAddrs      Selection `json:"destination_addresses"`
	Services       Selection `json:"services"`
}

type Action string

const (
	ActionAccept Action = "accept"
	ActionDrop   Action = "drop"
)

type Selection struct {
	Any  bool     `json:"any"`
	Refs []string `json:"refs"`  // ключи Object или Service
}

type Zone struct{ Source, Target string }

// SkippedItem — то, что не переносится (OSPF, >200 адресов без группировки, IPv6).
type SkippedItem struct {
	Key     string `json:"key"`
	Kind    string `json:"kind"`   // "service", "rule"
	Name    string `json:"name"`
	Reason  string `json:"reason"`
}