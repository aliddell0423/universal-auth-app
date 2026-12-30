package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestArchiveHashAPI(t *testing.T) {
	srv, db := testServer(t)
	defer srv.Close()
	defer db.Close()

	in := newPackageInput(t)
	body, _ := json.Marshal(in)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/credentials", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create %d", resp.StatusCode)
	}

	hash := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	pair, _ := json.Marshal(map[string]string{"credential_id": in.CredentialID, "file_hash": hash})
	put, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/archive-hashes", bytes.NewReader(pair))
	put.Header.Set("Authorization", "Bearer test-token")
	put.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("put %d", putResp.StatusCode)
	}

	get, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/archive-hashes/"+hash, nil)
	get.Header.Set("Authorization", "Bearer test-token")
	getResp, err := http.DefaultClient.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("get %d", getResp.StatusCode)
	}
	var out map[string]string
	if err := json.NewDecoder(getResp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out["credential_id"] != in.CredentialID {
		t.Fatalf("got %+v", out)
	}
}
