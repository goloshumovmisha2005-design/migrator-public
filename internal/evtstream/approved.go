// Package evtstream: загрузка утверждённых портов из нейтрального пакета.
//
// Путь: internal/evtstream/approved.go
package evtstream

import (
	"encoding/json"
	"fmt"
	"os"
)

// neutralService — схема сервиса нейтрального пакета (services.json).
type neutralService struct {
	Key              string   `json:"key"`
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol"`
	SourcePorts      []string `json:"source_ports"`
	DestinationPorts []string `json:"destination_ports"`
}

// LoadApprovedPortSpecs читает services.json и возвращает спецификации
// портов назначения всех сервисов в порядке следования в файле.
// Сервисы с протоколом ospf пропускаются.
func LoadApprovedPortSpecs(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("чтение services.json: %w", err)
	}
	var services []neutralService
	if err := json.Unmarshal(data, &services); err != nil {
		return nil, fmt.Errorf("разбор services.json: %w", err)
	}
	var specs []string
	for _, s := range services {
		if s.Protocol == "ospf" {
			continue
		}
		specs = append(specs, s.DestinationPorts...)
	}
	return specs, nil
}