package audit

type Kind string

const (
	KindConditionalAssign  Kind = "1.conditional_assignment"
	KindConditionalReturn  Kind = "2.conditional_return"
	KindBloatedConstructor Kind = "3.bloated_constructor"
	KindInlineExpression   Kind = "4.inline_expression"
)

var AllKinds = []Kind{
	KindConditionalAssign,
	KindConditionalReturn,
	KindBloatedConstructor,
	KindInlineExpression,
}

type Options struct {
	Root         string
	MaxSnippets  int
	ContextLines int
}

type Finding struct {
	Kind      Kind   `json:"kind"`
	File      string `json:"file"`
	FuncName  string `json:"func_name"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`

	LOCDelta int `json:"loc_delta"`

	Vars []string `json:"vars,omitempty"`

	Notes string `json:"notes,omitempty"`
}

type Snippet struct {
	Kind      Kind   `json:"kind"`
	File      string `json:"file"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Code      string `json:"code"`
}
