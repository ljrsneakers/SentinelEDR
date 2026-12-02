package vuln

import (
	"math"
	"strconv"
	"strings"
)

// cvssV3BaseScore 解析 CVSS 3.0/3.1 向量并计算基础分。OSV 的 severity.score
// 通常保存完整向量而非数字；无法识别时返回 false，调用方安全回落到中危。
func cvssV3BaseScore(vector string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) < 9 || (parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1") {
		return 0, false
	}
	metrics := make(map[string]string, len(parts)-1)
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if !ok || key == "" || value == "" {
			return 0, false
		}
		metrics[key] = value
	}
	scopeChanged := metrics["S"] == "C"
	if metrics["S"] != "U" && !scopeChanged {
		return 0, false
	}
	av, ok := cvssWeight(metrics["AV"], map[string]float64{"N": .85, "A": .62, "L": .55, "P": .20})
	if !ok {
		return 0, false
	}
	ac, ok := cvssWeight(metrics["AC"], map[string]float64{"L": .77, "H": .44})
	if !ok {
		return 0, false
	}
	prWeights := map[string]float64{"N": .85, "L": .62, "H": .27}
	if scopeChanged {
		prWeights = map[string]float64{"N": .85, "L": .68, "H": .50}
	}
	pr, ok := cvssWeight(metrics["PR"], prWeights)
	if !ok {
		return 0, false
	}
	ui, ok := cvssWeight(metrics["UI"], map[string]float64{"N": .85, "R": .62})
	if !ok {
		return 0, false
	}
	c, ok := cvssWeight(metrics["C"], map[string]float64{"N": 0, "L": .22, "H": .56})
	if !ok {
		return 0, false
	}
	i, ok := cvssWeight(metrics["I"], map[string]float64{"N": 0, "L": .22, "H": .56})
	if !ok {
		return 0, false
	}
	a, ok := cvssWeight(metrics["A"], map[string]float64{"N": 0, "L": .22, "H": .56})
	if !ok {
		return 0, false
	}

	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if scopeChanged {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	exploitability := 8.22 * av * ac * pr * ui
	base := math.Min(impact+exploitability, 10)
	if scopeChanged {
		base = math.Min(1.08*(impact+exploitability), 10)
	}
	return math.Ceil((base-1e-10)*10) / 10, true
}

func cvssWeight(value string, weights map[string]float64) (float64, bool) {
	weight, ok := weights[value]
	return weight, ok
}

func numericSeverityScore(raw string) (float64, bool) {
	score, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	return score, err == nil && score >= 0 && score <= 10
}
