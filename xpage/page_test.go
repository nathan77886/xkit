package xpage

import "testing"

func TestPageClamping(t *testing.T) {
	req := PageReq{Page: -3, PageSize: 999}
	n := req.Normalize()
	if n.Page != 1 || n.PageSize != MaxPageSize || req.Limit() != MaxPageSize || req.Offset() != 0 {
		t.Fatalf("unexpected normalized page: %+v", n)
	}

	req2 := PageReq{Page: 3, PageSize: 0}
	if req2.Limit() != DefaultPageSize || req2.Offset() != 40 {
		t.Fatalf("unexpected limit/offset: %d/%d", req2.Limit(), req2.Offset())
	}

	resp := NewPageResp[string](req2, 55, nil)
	if resp.Items == nil || len(resp.Items) != 0 || resp.Total != 55 || resp.Page != 3 || resp.PageSize != 20 {
		t.Fatalf("unexpected PageResp: %+v", resp)
	}
}
