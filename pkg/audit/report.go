package audit

type Report struct {
	Root          string `json:"root"`
	FilesIncluded int    `json:"files_included"`
	LOC           int    `json:"loc"`

	FuncsTotal       int `json:"funcs_total"`
	FuncsWithPattern int `json:"funcs_with_pattern"`

	PatternsTotal      int              `json:"patterns_total"`
	CountByKind        map[Kind]int     `json:"count_by_kind"`
	EstimatedLOCSaved  int              `json:"estimated_loc_saved"`
	AvgDeltaByKind     map[Kind]float64 `json:"avg_delta_by_kind"`
	LOCDeltasCollected int              `json:"loc_deltas_collected"`

	Findings []Finding `json:"findings"`
	Snippets []Snippet `json:"snippets"`

	NarrowCases []string `json:"narrow_cases"`
}

func (r *Report) TRPPercent() float64 {
	if r.FuncsTotal == 0 {
		return 0
	}
	return float64(r.FuncsWithPattern) * 100 / float64(r.FuncsTotal)
}

func (r *Report) TPKL() float64 {
	if r.LOC == 0 {
		return 0
	}
	return float64(r.PatternsTotal) / (float64(r.LOC) / 1000.0)
}

func (r *Report) AvgLOCDelta() float64 {
	if r.LOCDeltasCollected == 0 {
		return 0
	}

	var sum float64
	var n float64
	for _, k := range AllKinds {
		c := r.CountByKind[k]
		if c == 0 {
			continue
		}
		avg := r.AvgDeltaByKind[k]
		sum += avg * float64(c)
		n += float64(c)
	}
	if n == 0 {
		return 0
	}
	return sum / n
}
