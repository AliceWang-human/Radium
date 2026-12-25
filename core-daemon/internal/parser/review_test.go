package parser

import "testing"

func TestReviewQuotaPresence(t *testing.T) {
	for _, raw := range []string{"", "total=wrong;expire=-1", "total=-9;expire=missing"} {
		info := ParseUserInfoHeader(raw)
		if info.HasTotal || info.HasExpire {
			t.Fatal(raw)
		}
	}
	i := ParseUserInfoHeader("total=0;expire=0;upload=0;download=22")
	if !i.HasTotal || !i.HasExpire || !i.HasUpload || !i.HasDownload || i.Download != 22 {
		t.Fatal(i)
	}
	i = ParseUserInfoHeader("expire=1735500000;total=64000")
	if i.ExpireMs != 1735500000000 || i.Total != 64000 || i.HasUpload || i.HasDownload {
		t.Fatal(i)
	}
}
