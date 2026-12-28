// Генераторы синтетических текстовых конфигураций ASA и FortiGate.
// Адреса только из RFC 5737, вывод детерминирован.
//
// Путь: internal/legacy/textgen.go
package legacy

import (
	"fmt"
	"strings"
)

// TextGenOptions — параметры генерации текстовой конфигурации.
type TextGenOptions struct {
	RuleCount    int
	WithAny      bool
	WithBadProto bool // добавить правило с протоколом ip для проверки отказа
}

func (o TextGenOptions) norm() TextGenOptions {
	if o.RuleCount <= 0 {
		o.RuleCount = 6
	}
	return o
}

// GenASAConfig строит синтетическую конфигурацию Cisco ASA.
func GenASAConfig(opts TextGenOptions) []byte {
	o := opts.norm()
	var b strings.Builder
	b.WriteString("! synthetic Cisco ASA configuration\n")
	b.WriteString("object network OBJ_HOST_A\n host 192.0.2.10\n")
	b.WriteString("object network OBJ_NET_B\n subnet 198.51.100.0 255.255.255.0\n")
	b.WriteString("object network OBJ_RANGE_C\n range 203.0.113.10 203.0.113.20\n")
	b.WriteString("object-group network GRP_D\n")
	b.WriteString(" network-object object OBJ_HOST_A\n")
	b.WriteString(" network-object object OBJ_NET_B\n")
	b.WriteString(" network-object object OBJ_RANGE_C\n")
	b.WriteString("object service SVC_HTTPS\n service tcp destination eq 443\n")
	b.WriteString("object service SVC_DNS\n service udp destination eq 53\n")
	b.WriteString("object service SVC_ICMP\n service icmp\n")
	b.WriteString("access-group ACL_IN in interface inside\n")

	svc := []string{"tcp", "udp", "icmp"}
	ports := []string{"443", "53", ""}
	for i := 0; i < o.RuleCount; i++ {
		action := "permit"
		if i%3 == 2 {
			action = "deny"
		}
		p := svc[i%3]
		src := "object OBJ_HOST_A"
		if i%2 == 1 {
			src = "object-group GRP_D"
		}
		line := fmt.Sprintf("access-list ACL_IN extended %s %s %s object OBJ_NET_B", action, p, src)
		if ports[i%3] != "" {
			line += " eq " + ports[i%3]
		}
		if i%2 == 0 {
			line += " log"
		}
		b.WriteString(line + "\n")
	}
	if o.WithAny {
		b.WriteString("access-list ACL_IN extended permit tcp any object OBJ_NET_B eq 443\n")
	}
	if o.WithBadProto {
		b.WriteString("access-list ACL_IN extended deny ip any any\n")
	}
	return []byte(b.String())
}

// GenFortiGateConfig строит синтетическую конфигурацию FortiOS.
func GenFortiGateConfig(opts TextGenOptions) []byte {
	o := opts.norm()
	var b strings.Builder
	b.WriteString("# synthetic FortiGate configuration\n")
	b.WriteString("config firewall address\n")
	b.WriteString("    edit \"ADDR_HOST_A\"\n        set subnet 192.0.2.10 255.255.255.255\n    next\n")
	b.WriteString("    edit \"ADDR_NET_B\"\n        set subnet 198.51.100.0 255.255.255.0\n    next\n")
	b.WriteString("    edit \"ADDR_RANGE_C\"\n        set type iprange\n        set start-ip 203.0.113.10\n        set end-ip 203.0.113.20\n    next\n")
	b.WriteString("end\n")
	b.WriteString("config firewall addrgrp\n")
	b.WriteString("    edit \"GRP_D\"\n        set member \"ADDR_HOST_A\" \"ADDR_NET_B\" \"ADDR_RANGE_C\"\n    next\n")
	b.WriteString("end\n")
	b.WriteString("config firewall service custom\n")
	b.WriteString("    edit \"SVC_HTTPS\"\n        set tcp-portrange 443\n    next\n")
	b.WriteString("    edit \"SVC_DNS\"\n        set udp-portrange 53\n    next\n")
	b.WriteString("    edit \"SVC_ICMP\"\n        set protocol ICMP\n    next\n")
	b.WriteString("end\n")
	b.WriteString("config firewall policy\n")

	svc := []string{"SVC_HTTPS", "SVC_DNS", "SVC_ICMP"}
	for i := 0; i < o.RuleCount; i++ {
		action := "accept"
		if i%3 == 2 {
			action = "deny"
		}
		status := "enable"
		if i%4 == 3 {
			status = "disable"
		}
		log := "all"
		if i%2 == 1 {
			log = "disable"
		}
		src := "ADDR_HOST_A"
		if i%2 == 1 {
			src = "GRP_D"
		}
		b.WriteString(fmt.Sprintf("    edit %d\n", i+1))
		b.WriteString(fmt.Sprintf("        set name \"policy-%03d\"\n", i))
		b.WriteString("        set srcintf \"port1\"\n        set dstintf \"port2\"\n")
		b.WriteString(fmt.Sprintf("        set srcaddr \"%s\"\n", src))
		b.WriteString("        set dstaddr \"ADDR_NET_B\"\n")
		b.WriteString(fmt.Sprintf("        set action %s\n", action))
		b.WriteString(fmt.Sprintf("        set service \"%s\"\n", svc[i%3]))
		b.WriteString(fmt.Sprintf("        set status %s\n", status))
		b.WriteString(fmt.Sprintf("        set logtraffic %s\n", log))
		b.WriteString("    next\n")
	}
	if o.WithAny {
		b.WriteString("    edit 900\n        set name \"policy-any\"\n")
		b.WriteString("        set srcintf \"port1\"\n        set dstintf \"port2\"\n")
		b.WriteString("        set srcaddr \"all\"\n        set dstaddr \"ADDR_NET_B\"\n")
		b.WriteString("        set action accept\n        set service \"SVC_HTTPS\"\n")
		b.WriteString("        set status enable\n    next\n")
	}
	b.WriteString("end\n")
	return []byte(b.String())
}