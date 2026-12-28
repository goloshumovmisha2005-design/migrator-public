// Генератор синтетических выгрузок для проверки парсеров.
//
// Зачем: реальные выгрузки содержат конфиденциальные данные и не могут быть
// переданы. Генератор создаёт структурно правдоподобные конфиги с адресами
// только из RFC 5737, чтобы тесты доказывали работоспособность механизма
// «выгрузка → профиль → нейтральный пакет».
//
// Граница честности: совпадение с реальной выгрузкой конкретного вендора
// этим НЕ доказывается. Структура взята из публично документированного
// формата; сверка с санитайзненным реальным образцом — [УТОЧНИТЬ].
//
// Путь: internal/legacy/gen.go
package legacy

import (
	"fmt"
	"strings"
)

// GenOptions — параметры генерации.
type GenOptions struct {
	RuleCount  int
	Interfaces []string
	WithIPv6   bool // добавить правило inet6 для проверки отказа
	WithAny    bool // добавить правило с any
}

func (o GenOptions) withDefaults() GenOptions {
	out := o
	if out.RuleCount <= 0 {
		out.RuleCount = 6
	}
	if len(out.Interfaces) == 0 {
		out.Interfaces = []string{"lan", "wan"}
	}
	return out
}

// GenPfSenseXML строит синтетический config.xml.
// Вывод детерминирован: одинаковые параметры дают одинаковые байты.
func GenPfSenseXML(opts GenOptions) []byte {
	o := opts.withDefaults()
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<pfsense>\n  <filter>\n")

	pool := []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"}
	ports := []string{"443", "80", "53", "8000-8100", "3389"}
	protos := []string{"tcp", "udp", "icmp"}

	for i := 0; i < o.RuleCount; i++ {
		iface := o.Interfaces[i%len(o.Interfaces)]
		proto := protos[i%len(protos)]
		action := "pass"
		if i%3 == 2 {
			action = "block"
		}
		src := pool[i%len(pool)]
		dst := fmt.Sprintf("203.0.113.%d/32", (i%254)+1)

		b.WriteString("    <rule>\n")
		b.WriteString(fmt.Sprintf("      <descr>synthetic rule %03d</descr>\n", i))
		b.WriteString(fmt.Sprintf("      <type>%s</type>\n", action))
		b.WriteString(fmt.Sprintf("      <interface>%s</interface>\n", iface))
		b.WriteString("      <ipprotocol>inet</ipprotocol>\n")
		b.WriteString(fmt.Sprintf("      <protocol>%s</protocol>\n", proto))
		b.WriteString("      <source>\n")
		b.WriteString(fmt.Sprintf("        <address>%s</address>\n", src))
		b.WriteString("      </source>\n")
		b.WriteString("      <destination>\n")
		b.WriteString(fmt.Sprintf("        <address>%s</address>\n", dst))
		if proto != "icmp" {
			b.WriteString(fmt.Sprintf("        <port>%s</port>\n", ports[i%len(ports)]))
		}
		b.WriteString("      </destination>\n")
		if i%2 == 0 {
			b.WriteString("      <log></log>\n")
		}
		b.WriteString("    </rule>\n")
	}

	if o.WithAny {
		b.WriteString("    <rule>\n")
		b.WriteString("      <descr>synthetic any-source</descr>\n")
		b.WriteString("      <type>pass</type>\n")
		b.WriteString(fmt.Sprintf("      <interface>%s</interface>\n", o.Interfaces[0]))
		b.WriteString("      <ipprotocol>inet</ipprotocol>\n")
		b.WriteString("      <protocol>tcp</protocol>\n")
		b.WriteString("      <source><any></any></source>\n")
		b.WriteString("      <destination><address>192.0.2.10/32</address><port>443</port></destination>\n")
		b.WriteString("    </rule>\n")
	}

	if o.WithIPv6 {
		b.WriteString("    <rule>\n")
		b.WriteString("      <descr>synthetic ipv6</descr>\n")
		b.WriteString("      <type>pass</type>\n")
		b.WriteString(fmt.Sprintf("      <interface>%s</interface>\n", o.Interfaces[0]))
		b.WriteString("      <ipprotocol>inet6</ipprotocol>\n")
		b.WriteString("      <protocol>tcp</protocol>\n")
		b.WriteString("      <source><address>2001:db8::/32</address></source>\n")
		b.WriteString("      <destination><any></any></destination>\n")
		b.WriteString("    </rule>\n")
	}

	b.WriteString("  </filter>\n</pfsense>\n")
	return []byte(b.String())
}

// DefaultZoneMapping — сопоставление для синтетических прогонов.
// Это учебное сопоставление, а не рекомендация для боевой сети.
func DefaultZoneMapping() ZoneMapping {
	return ZoneMapping{
		Interfaces: map[string]string{"lan": "Trusted", "wan": "Untrusted"},
		DestZone:   "Untrusted",
	}
}