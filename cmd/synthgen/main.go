// cmd/synthgen — генератор нейтральных пакетов для проверки конвейера.
//
// Пишет только в указанный каталог (по умолчанию output/synth), секретов не
// читает и не пишет. Вывод детерминирован: одинаковые флаги дают одинаковые
// байты файлов. Ошибки записи и некорректные параметры приводят к ненулевому
// коду возврата.
//
// Путь: cmd/synthgen/main.go
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"migrator-go/internal/synth"
)

func main() { os.Exit(run()) }

func run() int {
	out := flag.String("out", "output/synth", "базовый каталог вывода (не должен попадать в git)")
	tier := flag.String("tier", synth.TierClean, "clean | edge | broken | all")
	count := flag.Int("count", 1, "число наборов на тир")
	seed := flag.Int64("seed", 20261228, "базовый seed, увеличивается на номер набора")
	addr := flag.Int("addr", 8, "число одиночных сетей")
	groups := flag.Int("groups", 3, "число групп")
	svcs := flag.Int("services", 5, "число сервисов")
	rules := flag.Int("rules", 10, "число правил")
	big := flag.Int("big", 220, "размер жирной группы для edge")
	force := flag.Bool("force", false, "перезаписывать существующие наборы")
	flag.Parse()

	tiers, err := expandTiers(*tier)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		return 2
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: создание каталога вывода:", err)
		return 2
	}

	written := 0
	for _, t := range tiers {
		for i := 0; i < *count; i++ {
			id := fmt.Sprintf("set-%s-%03d", t, i)
			dir := filepath.Join(*out, id)
			manifest := dir + ".manifest.json"

			if !*force {
				if _, err := os.Stat(dir); err == nil {
					fmt.Fprintf(os.Stderr, "ERROR: %s уже существует, добавьте -force\n", dir)
					return 2
				}
			}

			p, err := synth.Generate(synth.Options{
				ID: id, Tier: t, Seed: *seed + int64(i),
				AddrCount: *addr, GroupCount: *groups,
				ServiceCount: *svcs, RuleCount: *rules, BigGroupSize: *big,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "ERROR: генерация %s: %v\n", id, err)
				return 2
			}

			// clean и edge обязаны соответствовать контракту. Если генератор
			// выдал нарушения — это его баг, и молча писать такой набор нельзя.
			if t != synth.TierBroken {
				if v := p.ValidateSelf(); len(v) > 0 {
					fmt.Fprintf(os.Stderr, "ERROR: %s не соответствует контракту: %v\n", id, v)
					return 1
				}
			}

			if err := p.Write(dir, manifest); err != nil {
				fmt.Fprintln(os.Stderr, "ERROR:", err)
				return 2
			}
			written++
			fmt.Printf("OK %s -> %s (сетей=%d групп=%d сервисов=%d правил=%d)\n",
				id, dir,
				p.Report.Counts.Networks, p.Report.Counts.NetworkGroups,
				p.Report.Counts.Services, p.Report.Counts.Rules)
			if t == synth.TierBroken {
				fmt.Printf("   дефекты: %s\n", strings.Join(p.Defects, ", "))
			}
		}
	}

	fmt.Printf("\nНаборов записано: %d в %s\n", written, *out)
	fmt.Println("Проверьте .gitignore: каталог вывода не должен попадать в репозиторий.")
	return 0
}

// expandTiers разворачивает all в три тира, остальные значения проверяет.
func expandTiers(t string) ([]string, error) {
	switch t {
	case "all":
		return []string{synth.TierClean, synth.TierEdge, synth.TierBroken}, nil
	case synth.TierClean, synth.TierEdge, synth.TierBroken:
		return []string{t}, nil
	default:
		return nil, fmt.Errorf("неизвестный тир %q, ожидался clean|edge|broken|all", t)
	}
}