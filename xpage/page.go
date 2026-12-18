package xpage

const (
	DefaultPage     = 1
	DefaultPageSize = 20
	MinPageSize     = 1
	MaxPageSize     = 200
)

// PageReq defines standard pagination input clamped to [1..200].
type PageReq struct {
	Page     int `json:"page" query:"page"`
	PageSize int `json:"page_size" query:"page_size"`
}

// Normalize clamps Page to >= 1 and PageSize to [1..200].
func (p PageReq) Normalize() PageReq {
	out := p
	if out.Page < DefaultPage {
		out.Page = DefaultPage
	}
	if out.PageSize < MinPageSize {
		out.PageSize = DefaultPageSize
	} else if out.PageSize > MaxPageSize {
		out.PageSize = MaxPageSize
	}
	return out
}

// Limit returns the normalized page size in [1..200].
func (p PageReq) Limit() int {
	return p.Normalize().PageSize
}

// Offset returns the zero-based offset for SQL/list queries.
func (p PageReq) Offset() int {
	n := p.Normalize()
	return (n.Page - 1) * n.PageSize
}

// PageResp is the standard paginated list payload.
type PageResp[T any] struct {
	Items    []T   `json:"items"`
	Total    int64 `json:"total"`
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
}

// NewPageResp builds a PageResp from a PageReq, total count, and slice of items.
func NewPageResp[T any](req PageReq, total int64, items []T) PageResp[T] {
	n := req.Normalize()
	if items == nil {
		items = []T{}
	}
	return PageResp[T]{
		Items:    items,
		Total:    total,
		Page:     n.Page,
		PageSize: n.PageSize,
	}
}
