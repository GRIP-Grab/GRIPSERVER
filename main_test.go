package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	baseDir := t.TempDir()
	webDir := filepath.Join(baseDir, "Old-GRAB-Website-main")
	levelsWebDir := filepath.Join(webDir, "levels")
	if err := os.MkdirAll(levelsWebDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>home</html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(levelsWebDir, "index.html"), []byte("<html>levels</html>"), 0644); err != nil {
		t.Fatal(err)
	}
	s := NewServer(baseDir)
	t.Cleanup(func() {
		s.Close()
	})
	return s, baseDir
}

func doReq(s *Server, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "203.0.113.10:12345"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func registerUser(t *testing.T, s *Server, username, password string) (string, string) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{
		"user_name": username,
		"password":  password,
	})
	rec := doReq(s, "POST", "/g/v1/auth/register", bytes.NewReader(payload), map[string]string{
		"Content-Type": "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("register %s failed (%d): %s", username, rec.Code, rec.Body.String())
	}
	var resp struct {
		AccessToken string `json:"access_token"`
		UserID      string `json:"user_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.UserID, resp.AccessToken
}

func appendProtoVarintField(buf *bytes.Buffer, fieldNum uint64, val uint64) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], (fieldNum<<3)|0)
	buf.Write(tmp[:n])
	n = binary.PutUvarint(tmp[:], val)
	buf.Write(tmp[:n])
}

func appendProtoStringField(buf *bytes.Buffer, fieldNum uint64, val string) {
	var tmp [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(tmp[:], (fieldNum<<3)|2)
	buf.Write(tmp[:n])
	n = binary.PutUvarint(tmp[:], uint64(len(val)))
	buf.Write(tmp[:n])
	buf.WriteString(val)
}

func buildValidProtobufLevel(title, creators, desc string) []byte {
	var buf bytes.Buffer
	appendProtoVarintField(&buf, 1, 3)
	appendProtoStringField(&buf, 2, title)
	appendProtoStringField(&buf, 3, creators)
	appendProtoStringField(&buf, 4, desc)
	appendProtoVarintField(&buf, 5, 12)
	appendProtoVarintField(&buf, 7, 2)
	return buf.Bytes()
}

func publishTestLevel(t *testing.T, s *Server, userID, token, title string) string {
	t.Helper()
	lvlBytes := buildValidProtobufLevel(title, "Creator", "Test description")
	rec := doReq(s, "POST", "/g/v1/publish/"+url.PathEscape(userID)+"/?access_token="+url.QueryEscape(token), bytes.NewReader(lvlBytes), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("publish failed (%d): %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		LevelID string `json:"level_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.LevelID
}

func TestReportsResetRequiresStaffAndExactMatch(t *testing.T) {
	s, _ := newTestServer(t)
	adminID, adminTok := registerUser(t, s, "AdminUser", "secret123")
	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", adminID)
	regID, regTok := registerUser(t, s, "RegularUser", "secret123")

	lvl1 := publishTestLevel(t, s, adminID, adminTok, "Level One")
	lvl2 := publishTestLevel(t, s, adminID, adminTok, "Level Two")

	rec := doReq(s, "GET", "/g/v1/report/"+lvl1+"?reason=loweffort&access_token="+url.QueryEscape(regTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("report lvl1 failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReq(s, "GET", "/g/v1/report/"+lvl2+"?reason=other&access_token="+url.QueryEscape(regTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("report lvl2 failed (%d): %s", rec.Code, rec.Body.String())
	}

	rec = doReq(s, "GET", "/g/v1/reports_reset/"+lvl1+"?access_token="+url.QueryEscape(regTok), nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-staff reports_reset, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/g/v1/reports_reset/_?access_token="+url.QueryEscape(adminTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unexpected status %d", rec.Code)
	}
	var totalReports int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM reports").Scan(&totalReports)
	if totalReports != 2 {
		t.Fatalf("wildcard _ deleted reports: remaining=%d", totalReports)
	}

	rec = doReq(s, "GET", "/g/v1/reports_reset/"+lvl1+"?access_token="+url.QueryEscape(adminTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for staff reports_reset, got %d", rec.Code)
	}

	var cnt1, cnt2 int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM reports WHERE target_id = ?", lvl1).Scan(&cnt1)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM reports WHERE target_id = ?", lvl2).Scan(&cnt2)
	if cnt1 != 0 || cnt2 != 1 {
		t.Fatalf("expected lvl1=0 lvl2=1 reports after reset, got %d and %d (reporter=%s)", cnt1, cnt2, regID)
	}
}

func TestRateLimitIgnoresSpoofedIPAndLimitsAuth(t *testing.T) {
	s, _ := newTestServer(t)
	body := []byte(`{"user_name":"Nobody","password":"wrongpassword"}`)

	for i := 0; i < 15; i++ {
		rec := doReq(s, "POST", "/g/v1/auth/login", bytes.NewReader(body), map[string]string{
			"Content-Type":     "application/json",
			"CF-Connecting-IP": "198.51.100." + strconv.Itoa(i+1),
			"X-Forwarded-For":  "198.51.100." + strconv.Itoa(i+1),
		})
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("rate limited early at attempt %d", i)
		}
	}

	rec := doReq(s, "POST", "/g/v1/auth/login", bytes.NewReader(body), map[string]string{
		"Content-Type":     "application/json",
		"CF-Connecting-IP": "198.51.100.99",
		"X-Forwarded-For":  "198.51.100.99",
	})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 16th auth attempt with spoofed headers, got %d", rec.Code)
	}

	s.trustProxy = true
	recTrusted := doReq(s, "POST", "/g/v1/auth/login", bytes.NewReader(body), map[string]string{
		"Content-Type":     "application/json",
		"CF-Connecting-IP": "198.51.100.200",
	})
	if recTrusted.Code == http.StatusTooManyRequests {
		t.Fatalf("expected distinct bucket when trustProxy=true")
	}
}

func TestArgon2AndLegacyPasswordRehash(t *testing.T) {
	s, _ := newTestServer(t)
	userID, _ := registerUser(t, s, "ArgonUser", "strongpass99")

	var storedHash string
	if err := s.db.QueryRow("SELECT password_hash FROM users WHERE user_id = ?", userID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedHash, "argon2id$v=19$") {
		t.Fatalf("expected argon2id hash, got %q", storedHash)
	}

	rec := doReq(s, "POST", "/g/v1/auth/login", strings.NewReader(`{"user_name":"ArgonUser","password":"wrong"}`), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", rec.Code)
	}

	rec = doReq(s, "POST", "/g/v1/auth/login", strings.NewReader(`{"user_name":"ArgonUser","password":"strongpass99"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid argon2id login, got %d", rec.Code)
	}

	legacySalt := make([]byte, 16)
	for i := range legacySalt {
		legacySalt[i] = byte(i + 1)
	}
	legacyDK := derivePasswordHash("legacyPass1", legacySalt)
	legacyStored := hex.EncodeToString(legacySalt) + ":" + hex.EncodeToString(legacyDK)
	legacyUID := "usr_legacy12345678"
	_, err := s.db.Exec(`
		INSERT INTO users (user_id, service_type, service_token_hash, user_name, username_lower, password_hash, is_admin, is_moderator, is_banned, customizations, created_at)
		VALUES (?, 'web_account', 'legacyhash', 'LegacyUser', 'legacyuser', ?, 0, 0, 0, '{}', ?)
	`, legacyUID, legacyStored, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}

	rec = doReq(s, "POST", "/g/v1/auth/login", strings.NewReader(`{"user_name":"LegacyUser","password":"legacyPass1"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on legacy login, got %d: %s", rec.Code, rec.Body.String())
	}

	var upgradedHash string
	if err := s.db.QueryRow("SELECT password_hash FROM users WHERE user_id = ?", legacyUID).Scan(&upgradedHash); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(upgradedHash, "argon2id$v=19$") {
		t.Fatalf("expected legacy hash to upgrade to argon2id, got %q", upgradedHash)
	}

	rec = doReq(s, "POST", "/g/v1/auth/login", strings.NewReader(`{"user_name":"LegacyUser","password":"legacyPass1"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after transparent rehash, got %d", rec.Code)
	}
}

func TestAuthLogoutRevokesSession(t *testing.T) {
	s, _ := newTestServer(t)
	_, token := registerUser(t, s, "LogoutUser", "password123")

	rec := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(token), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 before logout, got %d", rec.Code)
	}

	rec = doReq(s, "POST", "/g/v1/auth/logout?access_token="+url.QueryEscape(token), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on logout, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(token), nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", rec.Code)
	}
}

func TestHTTPMethodEnforcement(t *testing.T) {
	s, _ := newTestServer(t)
	uid, tok := registerUser(t, s, "MethodUser", "password123")
	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", uid)
	lvlID := publishTestLevel(t, s, uid, tok, "Method Level")

	paths := []string{
		"/g/v1/delete_level/" + lvlID + "?access_token=" + url.QueryEscape(tok),
		"/g/v1/admin/delete_user/" + uid + "?access_token=" + url.QueryEscape(tok),
		"/g/v1/edit_level/" + lvlID + "?access_token=" + url.QueryEscape(tok),
		"/g/v1/publish/" + uid + "/?access_token=" + url.QueryEscape(tok),
	}
	for _, p := range paths {
		rec := doReq(s, "GET", p, nil, nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for GET %s, got %d", p, rec.Code)
		}
	}
}

func TestHiddenLevelAccessEnforcement(t *testing.T) {
	s, _ := newTestServer(t)
	ownerID, ownerTok := registerUser(t, s, "OwnerUser", "password123")
	_, otherTok := registerUser(t, s, "OtherUser", "password123")
	adminID, adminTok := registerUser(t, s, "ModAdmin", "password123")
	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", adminID)

	lvlID := publishTestLevel(t, s, ownerID, ownerTok, "Secret Level")
	rec := doReq(s, "GET", "/g/v1/hide/"+lvlID+"?access_token="+url.QueryEscape(adminTok), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hide failed (%d): %s", rec.Code, rec.Body.String())
	}

	checks := []struct {
		method string
		path   string
	}{
		{"GET", "/g/v1/details/" + lvlID},
		{"GET", "/g/v1/download/" + lvlID},
		{"GET", "/g/v1/statistics/" + lvlID},
		{"GET", "/g/v1/statistics_top_leaderboard/" + lvlID},
		{"POST", "/g/v1/play/" + lvlID},
		{"POST", "/g/v1/rate/" + lvlID + "?liked=true"},
		{"GET", "/g/v1/best_time/" + lvlID},
	}

	for _, c := range checks {
		sep := "?"
		if strings.Contains(c.path, "?") {
			sep = "&"
		}
		recOther := doReq(s, c.method, c.path+sep+"access_token="+url.QueryEscape(otherTok), nil, nil)
		if recOther.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for other user on %s %s, got %d", c.method, c.path, recOther.Code)
		}
		if c.path != "/g/v1/best_time/"+lvlID && c.path != "/g/v1/rate/"+lvlID+"?liked=true" {
			recAnon := doReq(s, c.method, c.path, nil, nil)
			if recAnon.Code != http.StatusNotFound {
				t.Fatalf("expected 404 for anon on %s %s, got %d", c.method, c.path, recAnon.Code)
			}
		}
	}

	for _, tok := range []string{ownerTok, adminTok} {
		for _, path := range []string{"/g/v1/details/" + lvlID, "/g/v1/download/" + lvlID, "/g/v1/statistics/" + lvlID} {
			recAllowed := doReq(s, "GET", path+"?access_token="+url.QueryEscape(tok), nil, nil)
			if recAllowed.Code != http.StatusOK {
				t.Fatalf("expected 200 for authorized viewer on %s, got %d", path, recAllowed.Code)
			}
		}
	}
}

func TestStaticPathTraversalBlocked(t *testing.T) {
	s, baseDir := newTestServer(t)
	_ = os.WriteFile(filepath.Join(baseDir, "secret.txt"), []byte("topsecret"), 0644)

	rec := doReq(s, "GET", "/web/../server_data/grab_server.db", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on path traversal, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/levels/../../secret.txt", nil, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on levels traversal, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/levelsfoo", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /levelsfoo, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/web/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /web/, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/levels/", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /levels/, got %d", rec.Code)
	}
}

func TestLocalSideQuestFlowAndRefresh(t *testing.T) {
	s, _ := newTestServer(t)

	webUID, webTok := registerUser(t, s, "WebPlayer", "password123")

	rec := doReq(s, "POST", "/sq/v2/oauth/checkshortcode", strings.NewReader(`{"device_id":"unknown_dev"}`), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown device_id, got %d", rec.Code)
	}

	rec = doReq(s, "POST", "/sq/v2/oauth/getshortcode", strings.NewReader(`{}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("getshortcode failed (%d): %s", rec.Code, rec.Body.String())
	}
	var shortResp struct {
		DeviceID string `json:"device_id"`
		Code     string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &shortResp); err != nil {
		t.Fatal(err)
	}
	if shortResp.Code == "" || shortResp.Code == "AUTO" {
		t.Fatalf("expected real generated shortcode, got %q", shortResp.Code)
	}

	rec = doReq(s, "POST", "/sq/v2/oauth/checkshortcode?nowait=1", strings.NewReader(`{"device_id":"`+shortResp.DeviceID+`"}`), nil)
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), "authorization_pending") {
		t.Fatalf("expected 202 authorization_pending before website approval, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = doReq(s, "POST", "/g/v1/auth/link_sidequest?access_token="+url.QueryEscape(webTok), strings.NewReader(`{"code":"`+shortResp.Code+`"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("link_sidequest failed (%d): %s", rec.Code, rec.Body.String())
	}

	rec = doReq(s, "POST", "/sq/v2/oauth/checkshortcode", strings.NewReader(`{"device_id":"`+shortResp.DeviceID+`"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("checkshortcode failed after approval (%d): %s", rec.Code, rec.Body.String())
	}
	var checkResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		UsersID      string `json:"users_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &checkResp); err != nil {
		t.Fatal(err)
	}

	rec = doReq(s, "GET", "/g/v1/get_access_token?service_type=sidequest&service_user_token="+url.QueryEscape(checkResp.AccessToken), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get_access_token failed (%d): %s", rec.Code, rec.Body.String())
	}
	var sess1 struct {
		AccessToken string   `json:"access_token"`
		UserID      string   `json:"user_id"`
		Info        UserInfo `json:"info"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sess1); err != nil {
		t.Fatal(err)
	}
	if sess1.UserID == webUID {
		t.Fatalf("expected non-destructive separate game account row, got same user_id %s", sess1.UserID)
	}
	if sess1.Info.UserName != "WebPlayer" {
		t.Fatalf("expected linked game account to share web display name WebPlayer, got %q", sess1.Info.UserName)
	}

	rec = doReq(s, "POST", "/g/v1/set_user_info?access_token="+url.QueryEscape(webTok), strings.NewReader(`{"user_name":"RenamedHero"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rename failed (%d): %s", rec.Code, rec.Body.String())
	}
	gameInfo, err := s.getUserInfoByID(sess1.UserID)
	if err != nil || gameInfo.UserName != "RenamedHero" {
		t.Fatalf("expected synced display name RenamedHero on game account, got %q (err=%v)", gameInfo.UserName, err)
	}

	if _, err := s.db.Exec("UPDATE users SET is_moderator = 1 WHERE user_id = ?", webUID); err != nil {
		t.Fatal(err)
	}
	modGameInfo, err := s.getUserInfoByID(sess1.UserID)
	if err != nil || !modGameInfo.IsModerator {
		t.Fatalf("expected game account to inherit mod role from website account, got mod=%v err=%v", modGameInfo.IsModerator, err)
	}

	lvlID := publishTestLevel(t, s, sess1.UserID, sess1.AccessToken, "Linked Upload")
	var ownerUID string
	if err := s.db.QueryRow("SELECT user_id FROM levels WHERE identifier = ?", lvlID).Scan(&ownerUID); err != nil || ownerUID != webUID {
		t.Fatalf("expected level published from headset to belong to website account %s, got %s (err=%v)", webUID, ownerUID, err)
	}

	rec = doReq(s, "GET", "/g/v1/auth/linked_accounts?access_token="+url.QueryEscape(webTok), nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), sess1.UserID) {
		t.Fatalf("expected linked_accounts to include %s, got %d: %s", sess1.UserID, rec.Code, rec.Body.String())
	}

	rec = doReq(s, "POST", "/g/v1/auth/unlink_sidequest?access_token="+url.QueryEscape(webTok), strings.NewReader(`{"game_user_id":"`+sess1.UserID+`"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("unlink_sidequest failed (%d): %s", rec.Code, rec.Body.String())
	}
	if _, err := s.getUserInfoByID(sess1.UserID); err != nil {
		t.Fatalf("expected game account to remain intact after unlink, got err=%v", err)
	}
	if _, err := s.getUserInfoByID(webUID); err != nil {
		t.Fatalf("expected web account to remain intact after unlink, got err=%v", err)
	}

	formBody := "grant_type=refresh_token&refresh_token=" + url.QueryEscape(checkResp.RefreshToken)
	rec = doReq(s, "POST", "/sq/v2/oauth/token", strings.NewReader(formBody), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth/token refresh failed (%d): %s", rec.Code, rec.Body.String())
	}
	var refreshResp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &refreshResp); err != nil {
		t.Fatal(err)
	}

	rec = doReq(s, "GET", "/g/v1/get_access_token?service_type=sidequest&service_user_token="+url.QueryEscape(refreshResp.AccessToken), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get_access_token after refresh failed (%d): %s", rec.Code, rec.Body.String())
	}
	var sess2 struct {
		UserID string `json:"user_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &sess2); err != nil {
		t.Fatal(err)
	}
	if sess1.UserID == "" || sess1.UserID != sess2.UserID {
		t.Fatalf("expected same user_id across refresh, got %q and %q", sess1.UserID, sess2.UserID)
	}

	recForged := doReq(s, "GET", "/g/v1/get_access_token?service_type=sidequest&service_user_token=forged_token_123&service_user_id=sq_999", nil, nil)
	if recForged.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on forged token, got %d", recForged.Code)
	}
}

func TestPublicLinkingDisabledAndAdminMergeWorks(t *testing.T) {
	s, _ := newTestServer(t)
	webID, webTok := registerUser(t, s, "WebAccount", "websecret1")

	for _, ep := range []struct {
		method string
		path   string
	}{
		{"POST", "/g/v1/auth/link_code?access_token=" + url.QueryEscape(webTok)},
		{"GET", "/g/v1/auth/link_status?access_token=" + url.QueryEscape(webTok)},
		{"GET", "/g/v1/auth/nearby_game?access_token=" + url.QueryEscape(webTok)},
		{"POST", "/g/v1/auth/claim_nearby?access_token=" + url.QueryEscape(webTok)},
		{"POST", "/g/v1/auth/link?access_token=" + url.QueryEscape(webTok)},
	} {
		rec := doReq(s, ep.method, ep.path, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on disabled public link endpoint %s %s, got %d", ep.method, ep.path, rec.Code)
		}
	}

	rec := doReq(s, "POST", "/sq/v2/oauth/getshortcode", strings.NewReader(`{}`), nil)
	var sc struct {
		DeviceID string `json:"device_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sc)
	rec = doReq(s, "POST", "/sq/v2/oauth/checkshortcode", strings.NewReader(`{"device_id":"`+sc.DeviceID+`"}`), nil)
	var sqTokens struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sqTokens)
	rec = doReq(s, "GET", "/g/v1/get_access_token?service_type=sidequest&service_user_token="+url.QueryEscape(sqTokens.AccessToken), nil, nil)
	var gameAuth struct {
		UserID string `json:"user_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &gameAuth)

	if err := s.mergeUsers(webID, gameAuth.UserID); err != nil {
		t.Fatalf("admin mergeUsers failed: %v", err)
	}

	recLogin := doReq(s, "POST", "/g/v1/auth/login", strings.NewReader(`{"user_name":"WebAccount","password":"websecret1"}`), nil)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("expected web login to remain valid after admin merge (%d): %s", recLogin.Code, recLogin.Body.String())
	}
}

func TestPublishValidationPlayIntegrityLeaderboardAndBestTime(t *testing.T) {
	s, _ := newTestServer(t)
	uid1, tok1 := registerUser(t, s, "PlayerOne", "password123")
	uid2, tok2 := registerUser(t, s, "PlayerTwo", "password123")

	recGarbage := doReq(s, "POST", "/g/v1/publish/"+uid1+"/?access_token="+url.QueryEscape(tok1), strings.NewReader("not protobuf"), nil)
	if recGarbage.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on garbage publish, got %d", recGarbage.Code)
	}

	lvlID := publishTestLevel(t, s, uid1, tok1, "Valid Map")

	for _, bad := range []struct {
		urlSuffix string
		body      string
	}{
		{"?best_time=0.001&access_token=" + url.QueryEscape(tok1), ""},
		{"?best_time=NaN&access_token=" + url.QueryEscape(tok1), ""},
		{"?access_token=" + url.QueryEscape(tok1), `{"best_time": 100000}`},
	} {
		var rBody io.Reader
		if bad.body != "" {
			rBody = strings.NewReader(bad.body)
		}
		recBad := doReq(s, "POST", "/g/v1/play/"+lvlID+bad.urlSuffix, rBody, nil)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid best_time (%s / %s), got %d", bad.urlSuffix, bad.body, recBad.Code)
		}
	}

	recBest := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok1), strings.NewReader(`{"best_time":12.5}`), nil)
	if recBest.Code != http.StatusOK {
		t.Fatalf("play 12.5 failed (%d): %s", recBest.Code, recBest.Body.String())
	}

	oldTS := time.Now().Unix() - 1000
	_, _ = s.db.Exec("UPDATE level_plays SET updated_at = ? WHERE level_id = ? AND user_id = ?", oldTS, lvlID, uid1)

	recSlower := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok1), strings.NewReader(`{"best_time":20.0}`), nil)
	if recSlower.Code != http.StatusOK {
		t.Fatalf("play 20.0 failed (%d)", recSlower.Code)
	}

	var storedBest float64
	var storedTS int64
	_ = s.db.QueryRow("SELECT best_time, updated_at FROM level_plays WHERE level_id = ? AND user_id = ?", lvlID, uid1).Scan(&storedBest, &storedTS)
	if storedBest != 12.5 || storedTS != oldTS {
		t.Fatalf("expected best=12.5 ts=%d after slower run, got best=%v ts=%d", oldTS, storedBest, storedTS)
	}

	_ = doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok2), strings.NewReader(`{"best_time":5.5}`), nil)
	_, _ = s.db.Exec("UPDATE users SET is_banned = 1 WHERE user_id = ?", uid2)

	recLB := doReq(s, "GET", "/g/v1/statistics_top_leaderboard/"+uid1+"/"+lvlID+"?limit=100", nil, nil)
	if recLB.Code != http.StatusOK {
		t.Fatalf("leaderboard failed (%d)", recLB.Code)
	}
	var lb []LeaderboardEntry
	_ = json.Unmarshal(recLB.Body.Bytes(), &lb)
	if len(lb) != 1 || lb[0].UserID != uid1 {
		t.Fatalf("expected only non-banned user %s on leaderboard, got %+v", uid1, lb)
	}

	recZeroBT := doReq(s, "GET", "/g/v1/play/"+uid1+"/"+lvlID+"?best_time=0&access_token="+url.QueryEscape(tok1), nil, nil)
	if recZeroBT.Code != http.StatusOK {
		t.Fatalf("expected 200 for best_time=0 start play, got %d: %s", recZeroBT.Code, recZeroBT.Body.String())
	}

	recBTByQuery := doReq(s, "GET", "/g/v1/best_time/"+uid1+"/"+lvlID+"?user_id="+url.QueryEscape(uid1), nil, nil)
	if recBTByQuery.Code != http.StatusOK || strings.TrimSpace(recBTByQuery.Body.String()) != "12.5" {
		t.Fatalf("expected 200 '12.5' for best_time with user_id, got %d: %q", recBTByQuery.Code, recBTByQuery.Body.String())
	}

	recUnauthBT := doReq(s, "GET", "/g/v1/best_time/"+lvlID, nil, nil)
	if recUnauthBT.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated best_time without user_id, got %d", recUnauthBT.Code)
	}
}

func TestUnknownRoutesTimestampAndLogging(t *testing.T) {
	s, _ := newTestServer(t)

	rec := doReq(s, "GET", "/g/v1/does_not_exist", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown /g/v1 route, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/random_unknown_path", nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown root route, got %d", rec.Code)
	}

	rec = doReq(s, "POST", "/l/v1/log", strings.NewReader(`{"event":"startup"}`), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /l/v1/log, got %d", rec.Code)
	}

	rec = doReq(s, "GET", "/g/v1/timestamp", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /g/v1/timestamp, got %d", rec.Code)
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(rec.Body.String()), 10, 64)
	if err != nil || ts < 1700000000 {
		t.Fatalf("expected valid integer timestamp, got %q (err=%v)", rec.Body.String(), err)
	}
}

func TestWildcardLevelLookupAndFavorites(t *testing.T) {
	s, _ := newTestServer(t)
	ownerID, ownerTok := registerUser(t, s, "FavOwner", "password123")
	_, otherTok := registerUser(t, s, "FavOther", "password123")
	lvlID := publishTestLevel(t, s, ownerID, ownerTok, "Public Map")

	recWildcard := doReq(s, "GET", "/g/v1/details/%25", nil, nil)
	if recWildcard.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on wildcard level lookup, got %d", recWildcard.Code)
	}

	recFav := doReq(s, "GET", "/g/v1/add_favorite_level?level_id="+url.QueryEscape(lvlID)+"&access_token="+url.QueryEscape(otherTok), nil, nil)
	if recFav.Code != http.StatusOK {
		t.Fatalf("expected 200 adding public favorite, got %d", recFav.Code)
	}

	recBadFav := doReq(s, "GET", "/g/v1/add_favorite_level?level_id=lvl_doesnotexist&access_token="+url.QueryEscape(otherTok), nil, nil)
	if recBadFav.Code != http.StatusNotFound {
		t.Fatalf("expected 404 adding nonexistent favorite, got %d", recBadFav.Code)
	}

	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", ownerID)
	_ = doReq(s, "GET", "/g/v1/hide/"+lvlID+"?access_token="+url.QueryEscape(ownerTok), nil, nil)

	recIds := doReq(s, "GET", "/g/v1/get_favorite_levels?ids_only=true&access_token="+url.QueryEscape(otherTok), nil, nil)
	if recIds.Code != http.StatusOK {
		t.Fatalf("expected 200 on ids_only, got %d", recIds.Code)
	}
	var ids []string
	_ = json.Unmarshal(recIds.Body.Bytes(), &ids)
	if len(ids) != 0 {
		t.Fatalf("expected hidden level to be excluded from favorite ids_only, got %v", ids)
	}
}

func TestCosmeticOwnershipEnforcement(t *testing.T) {
	baseDir := t.TempDir()
	webDir := filepath.Join(baseDir, "Old-GRAB-Website-main")
	_ = os.MkdirAll(filepath.Join(webDir, "levels"), 0755)
	_ = os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>home</html>"), 0644)
	_ = os.WriteFile(filepath.Join(webDir, "levels", "index.html"), []byte("<html>levels</html>"), 0644)

	cosDir := filepath.Join(baseDir, "grab-windows_independent", "Resources", "cosmetics")
	_ = os.MkdirAll(filepath.Join(cosDir, "head", "hat"), 0755)
	_ = os.MkdirAll(filepath.Join(cosDir, "hand"), 0755)
	_ = os.WriteFile(filepath.Join(cosDir, "head", "hat", "crown_royal.sgm"), []byte("sgm"), 0644)
	_ = os.WriteFile(filepath.Join(cosDir, "head", "hat", "cowboyhat_basic_dev.sgm"), []byte("sgm"), 0644)
	_ = os.WriteFile(filepath.Join(cosDir, "hand", "sphere_basic.sgm"), []byte("sgm"), 0644)

	s := NewServer(baseDir)
	t.Cleanup(func() { s.Close() })

	_, tok := registerUser(t, s, "CosmeticUser", "password123")

	recInfo := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(tok), nil, nil)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("get_user_info failed (%d)", recInfo.Code)
	}
	var info UserInfo
	_ = json.Unmarshal(recInfo.Body.Bytes(), &info)
	hasFree := false
	for _, prod := range info.OwnedProducts {
		if prod == "free_cosmetics" {
			hasFree = true
		}
		if prod == "dev_cosmetics" {
			t.Fatalf("normal user should not own dev_cosmetics")
		}
	}
	if !hasFree {
		t.Fatalf("expected new user to own free_cosmetics, got %v", info.OwnedProducts)
	}

	recCatalog := doReq(s, "GET", "/g/v1/get_shop_catalog?version=2", nil, nil)
	if recCatalog.Code != http.StatusOK {
		t.Fatalf("get_shop_catalog failed (%d)", recCatalog.Code)
	}
	var catalogResp []map[string]interface{}
	if err := json.Unmarshal(recCatalog.Body.Bytes(), &catalogResp); err != nil || len(catalogResp) < 3 {
		t.Fatalf("expected top-level array catalog with color pickers and sections, got: %s", recCatalog.Body.String())
	}
	if catalogResp[2]["product"] != "free_hats" {
		t.Fatalf("expected cosmetic section to reference free_hats product, got: %#v", catalogResp[2])
	}

	recItems := doReq(s, "GET", "/g/v1/get_shop_items?access_token="+url.QueryEscape(tok), nil, nil)
	if recItems.Code != http.StatusOK {
		t.Fatalf("get_shop_items failed (%d)", recItems.Code)
	}
	var itemsResp map[string]map[string]interface{}
	if err := json.Unmarshal(recItems.Body.Bytes(), &itemsResp); err != nil {
		t.Fatalf("expected top-level dictionary for get_shop_items: %v", err)
	}
	if itemsResp["head/hat/crown_royal"]["type"] != "head/hat" || itemsResp["head/hat/crown_royal"]["file"] != "cosmetics/head/hat/crown_royal" {
		t.Fatalf("unexpected item metadata: %#v", itemsResp["head/hat/crown_royal"])
	}

	recProducts := doReq(s, "GET", "/g/v1/get_shop_products?version=2", nil, nil)
	if recProducts.Code != http.StatusOK {
		t.Fatalf("get_shop_products failed (%d)", recProducts.Code)
	}
	var productsResp map[string]map[string]interface{}
	if err := json.Unmarshal(recProducts.Body.Bytes(), &productsResp); err != nil || productsResp["free_cosmetics"] == nil {
		t.Fatalf("expected top-level dictionary with free_cosmetics, got: %s", recProducts.Body.String())
	}

	recEquipDev := doReq(s, "POST", "/g/v1/set_active_customizations?access_token="+url.QueryEscape(tok), strings.NewReader(`{"items":{"head/hat":"head/hat/cowboyhat_basic_dev"}}`), nil)
	if recEquipDev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 equipping dev cosmetic, got %d: %s", recEquipDev.Code, recEquipDev.Body.String())
	}

	recEquipGamePayload := doReq(s, "POST", "/g/v1/set_active_customizations?access_token="+url.QueryEscape(tok), strings.NewReader(`{"items":{"head/hat":"head/hat/crown_royal","hand":"hand/sphere_basic"},"player_color_primary":{"color":[1,0,0]},"player_color_secondary":{"color":[0,1,0]}}`), nil)
	if recEquipGamePayload.Code != http.StatusOK {
		t.Fatalf("expected 200 setting game customizations, got %d: %s", recEquipGamePayload.Code, recEquipGamePayload.Body.String())
	}

	recInfoAfter := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(tok), nil, nil)
	var infoAfter UserInfo
	_ = json.Unmarshal(recInfoAfter.Body.Bytes(), &infoAfter)
	itemsAfter, _ := infoAfter.ActiveCustomizations["items"].(map[string]interface{})
	if itemsAfter["head/hat"] != "head/hat/crown_royal" {
		t.Fatalf("expected saved head/hat cosmetic in user info, got %#v", infoAfter.ActiveCustomizations)
	}

	recHighColor := doReq(s, "POST", "/g/v1/set_active_customizations?access_token="+url.QueryEscape(tok), strings.NewReader(`{"player_color_primary":{"color":[5,50,255]}}`), nil)
	if recHighColor.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for normal user setting high color, got %d: %s", recHighColor.Code, recHighColor.Body.String())
	}
	recNegColor := doReq(s, "POST", "/g/v1/set_active_customizations?access_token="+url.QueryEscape(tok), strings.NewReader(`{"player_color_primary":{"color":[-10,0,-5]}}`), nil)
	if recNegColor.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for normal user setting negative color, got %d: %s", recNegColor.Code, recNegColor.Body.String())
	}

	_, _ = s.db.Exec("UPDATE users SET is_moderator = 1 WHERE user_id = ?", info.UserID)
	recModColors := doReq(s, "POST", "/g/v1/set_active_customizations?access_token="+url.QueryEscape(tok), strings.NewReader(`{"player_color_primary":{"color":[-10,0,-5]},"player_color_secondary":{"color":[0,10,255]}}`), nil)
	if recModColors.Code != http.StatusOK {
		t.Fatalf("expected 200 for mod setting extended/negative colors, got %d: %s", recModColors.Code, recModColors.Body.String())
	}
	recModInfo := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(tok), nil, nil)
	var modInfo UserInfo
	_ = json.Unmarshal(recModInfo.Body.Bytes(), &modInfo)
	modPrim, _ := modInfo.ActiveCustomizations["player_color_primary"].(map[string]interface{})
	modPrimArr, _ := modPrim["color"].([]interface{})
	if len(modPrimArr) != 3 || modPrimArr[0] != float64(-10) {
		t.Fatalf("expected negative primary color preserved for mod, got %#v", modInfo.ActiveCustomizations)
	}

	recPurchase := doReq(s, "POST", "/g/v1/process_oculus_purchase", strings.NewReader(`{"product_id":"head/hat/crown_royal"}`), nil)
	if recPurchase.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on purchase endpoint, got %d", recPurchase.Code)
	}
}

func TestMetricsEndpointAndOnlineTracking(t *testing.T) {
	s, _ := newTestServer(t)
	uid, tok := registerUser(t, s, "OnlinePlayer", "password123")
	lvlID := publishTestLevel(t, s, uid, tok, "Metrics Map")

	recPlay := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok), strings.NewReader(`{"best_time":15.2}`), nil)
	if recPlay.Code != http.StatusOK {
		t.Fatalf("play failed (%d)", recPlay.Code)
	}

	recMetrics := doReq(s, "GET", "/g/v1/metrics?hours=24", nil, nil)
	if recMetrics.Code != http.StatusOK {
		t.Fatalf("expected 200 on /g/v1/metrics, got %d: %s", recMetrics.Code, recMetrics.Body.String())
	}

	var payload struct {
		OnlinePlayers int            `json:"online_players"`
		PeakOnline    int            `json:"peak_online"`
		TotalUsers    int            `json:"total_users"`
		TotalLevels   int            `json:"total_levels"`
		TotalPlays    int            `json:"total_plays"`
		TotalFinishes int            `json:"total_finishes"`
		History       []MetricsPoint `json:"history"`
	}
	if err := json.Unmarshal(recMetrics.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.OnlinePlayers < 1 || payload.TotalUsers < 1 || payload.TotalLevels < 1 || payload.TotalPlays < 1 || payload.TotalFinishes < 1 || len(payload.History) < 1 {
		t.Fatalf("unexpected metrics payload: %+v", payload)
	}
}

func TestFavoritesAndReportListsDoNotDeadlock(t *testing.T) {
	s, _ := newTestServer(t)
	adminID, adminTok := registerUser(t, s, "DeadlockAdmin", "password123")
	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", adminID)
	otherID, otherTok := registerUser(t, s, "DeadlockUser", "password123")
	lvlID := publishTestLevel(t, s, adminID, adminTok, "Fav Report Map")

	recFavAdd := doReq(s, "GET", "/g/v1/add_favorite_level?level_id="+url.QueryEscape(lvlID)+"&access_token="+url.QueryEscape(otherTok), nil, nil)
	if recFavAdd.Code != http.StatusOK {
		t.Fatalf("add favorite failed: %d", recFavAdd.Code)
	}
	recFavList := doReq(s, "GET", "/g/v1/get_favorite_levels?access_token="+url.QueryEscape(otherTok), nil, nil)
	if recFavList.Code != http.StatusOK {
		t.Fatalf("get_favorite_levels failed: %d", recFavList.Code)
	}

	_ = doReq(s, "GET", "/g/v1/report/"+lvlID+"?reason=loweffort&access_token="+url.QueryEscape(otherTok), nil, nil)
	_ = doReq(s, "GET", "/g/v1/report/"+otherID+"?reason=other&access_token="+url.QueryEscape(adminTok), nil, nil)

	recRepLvl := doReq(s, "GET", "/g/v1/report_list?type=level&access_token="+url.QueryEscape(adminTok), nil, nil)
	if recRepLvl.Code != http.StatusOK || !strings.Contains(recRepLvl.Body.String(), lvlID) {
		t.Fatalf("report_list level failed (%d): %s", recRepLvl.Code, recRepLvl.Body.String())
	}
	recRepUsr := doReq(s, "GET", "/g/v1/report_list?type=user&access_token="+url.QueryEscape(adminTok), nil, nil)
	if recRepUsr.Code != http.StatusOK || !strings.Contains(recRepUsr.Body.String(), otherID) {
		t.Fatalf("report_list user failed (%d): %s", recRepUsr.Code, recRepUsr.Body.String())
	}
}

func TestClientCrashFixes(t *testing.T) {
	s, dir := newTestServer(t)
	handDir := filepath.Join(dir, "cosmetics", "hand")
	if err := os.MkdirAll(handDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(handDir, "sphere_basic.sgm"), []byte("sgm"), 0644); err != nil {
		t.Fatal(err)
	}
	s.scanCosmetics(filepath.Join(dir, "cosmetics"))

	handItem, ok := s.items["hand/sphere_basic"]
	if !ok {
		t.Fatalf("expected hand/sphere_basic in shop items")
	}
	if handItem["class"] != "static" {
		t.Fatalf("expected hand/sphere_basic class=static, got %v", handItem["class"])
	}
	if handItem["materials_v2"] == nil {
		t.Fatalf("expected hand/sphere_basic materials_v2 to be set")
	}

	userID, tok := registerUser(t, s, "CrashFixUser", "password123")
	_, _ = s.db.Exec("UPDATE users SET customizations = ? WHERE user_id = ?", `{"player_color_primary":{"color":[1,0,0]}}`, userID)
	recInfo := doReq(s, "GET", "/g/v1/get_user_info?user_id="+url.QueryEscape(userID), nil, nil)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("get_user_info failed: %d", recInfo.Code)
	}
	var infoResp map[string]interface{}
	if err := json.Unmarshal(recInfo.Body.Bytes(), &infoResp); err != nil {
		t.Fatal(err)
	}
	ac, _ := infoResp["active_customizations"].(map[string]interface{})
	if _, hasItems := ac["items"]; !hasItems {
		t.Fatalf("expected active_customizations.items to always be present: %v", ac)
	}
	if _, hasSec := ac["player_color_secondary"]; !hasSec {
		t.Fatalf("expected active_customizations.player_color_secondary to always be present: %v", ac)
	}

	lvlID := publishTestLevel(t, s, userID, tok, "Pagination And Fav Map")
	recFav := doReq(s, "GET", "/g/v1/add_favorite_level?level_id="+url.QueryEscape(lvlID)+"&access_token="+url.QueryEscape(tok), nil, nil)
	if recFav.Code != http.StatusOK {
		t.Fatalf("add_favorite_level failed: %d", recFav.Code)
	}
	var favMeta LevelMeta
	if err := json.Unmarshal(recFav.Body.Bytes(), &favMeta); err != nil {
		t.Fatal(err)
	}
	if favMeta.Identifier != lvlID || favMeta.DataKey == "" {
		t.Fatalf("expected add_favorite_level to return full LevelMeta, got: %s", recFav.Body.String())
	}

	recPage1 := doReq(s, "GET", "/g/v1/list?type=newest&user_id="+url.QueryEscape(userID), nil, nil)
	var page1 []LevelMeta
	if err := json.Unmarshal(recPage1.Body.Bytes(), &page1); err != nil || len(page1) != 1 {
		t.Fatalf("expected 1 level on page 1, got %d (%s)", len(page1), recPage1.Body.String())
	}
	recPage2 := doReq(s, "GET", "/g/v1/list?type=newest&user_id="+url.QueryEscape(userID)+"&page_timestamp="+strconv.FormatInt(page1[0].PageTimestamp, 10), nil, nil)
	var page2 []LevelMeta
	if err := json.Unmarshal(recPage2.Body.Bytes(), &page2); err != nil || len(page2) != 0 {
		t.Fatalf("expected 0 levels on page 2 after page_timestamp, got %d (%s)", len(page2), recPage2.Body.String())
	}
}


func TestBotVerifyAndBanEndpoints(t *testing.T) {
	s, _ := newTestServer(t)
	s.botSecret = "test-bot-secret-123"

	ownerID, ownerTok := registerUser(t, s, "BotMapAuthor", "password123")
	lvlID := publishTestLevel(t, s, ownerID, ownerTok, "Bot Verify Map")

	rec := doReq(s, "POST", "/g/v1/bot/verify_level", strings.NewReader(`{"level_id":"`+lvlID+`","verified":true}`), nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bot secret, got %d", rec.Code)
	}

	headers := map[string]string{"X-Bot-Secret": "test-bot-secret-123"}
	rec = doReq(s, "POST", "/g/v1/bot/verify_level", strings.NewReader(`{"level_id":"`+lvlID+`","verified":true,"moderator":"AdminMod"}`), headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("bot verify_level failed (%d): %s", rec.Code, rec.Body.String())
	}
	var verified int
	if err := s.db.QueryRow("SELECT verified FROM levels WHERE identifier = ?", lvlID).Scan(&verified); err != nil || verified != 1 {
		t.Fatalf("expected verified=1, got %d (err=%v)", verified, err)
	}

	rec = doReq(s, "POST", "/g/v1/bot/ban_user", strings.NewReader(`{"user":"BotMapAuthor","duration":"24h","reason":"Griefing","moderator":"AdminMod"}`), headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("bot ban_user failed (%d): %s", rec.Code, rec.Body.String())
	}
	if banned, exp, reason := s.isUserCurrentlyBanned(ownerID); !banned || exp <= 0 || reason != "Griefing" {
		t.Fatalf("expected active timed ban, got banned=%v exp=%d reason=%q", banned, exp, reason)
	}

	if _, err := s.db.Exec("UPDATE users SET ban_expires_at = ? WHERE user_id = ?", time.Now().Unix()-10, ownerID); err != nil {
		t.Fatal(err)
	}
	if banned, _, _ := s.isUserCurrentlyBanned(ownerID); banned {
		t.Fatalf("expected expired timed ban to auto-unban")
	}
}

func TestWebProfileLeaderboardsAndAdminEndpoints(t *testing.T) {
	s, dir := newTestServer(t)
	hatDir := filepath.Join(dir, "cosmetics", "head", "hat")
	if err := os.MkdirAll(hatDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hatDir, "crown_royal.sgm"), []byte("sgm"), 0644); err != nil {
		t.Fatal(err)
	}
	s.scanCosmetics(filepath.Join(dir, "cosmetics"))

	adminID, adminTok := registerUser(t, s, "WebAdminUser", "password123")
	_, _ = s.db.Exec("UPDATE users SET is_admin = 1 WHERE user_id = ?", adminID)
	playerID, playerTok := registerUser(t, s, "WebRunnerUser", "password123")

	lvlID := publishTestLevel(t, s, playerID, playerTok, "Profile Test Map")
	recPlay := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(playerTok), strings.NewReader(`{"best_time":12.5}`), nil)
	if recPlay.Code != http.StatusOK {
		t.Fatalf("play failed (%d): %s", recPlay.Code, recPlay.Body.String())
	}

	recProf := doReq(s, "GET", "/g/v1/player_profile?user_id="+url.QueryEscape(playerID), nil, nil)
	if recProf.Code != http.StatusOK {
		t.Fatalf("player_profile failed (%d): %s", recProf.Code, recProf.Body.String())
	}
	var prof map[string]interface{}
	if err := json.Unmarshal(recProf.Body.Bytes(), &prof); err != nil {
		t.Fatal(err)
	}
	if prof["user_id"] != playerID || int(prof["world_records_count"].(float64)) != 1 {
		t.Fatalf("unexpected player profile: %+v", prof)
	}

	recBoard := doReq(s, "GET", "/g/v1/global_leaderboards", nil, nil)
	if recBoard.Code != http.StatusOK {
		t.Fatalf("global_leaderboards failed (%d): %s", recBoard.Code, recBoard.Body.String())
	}
	var board map[string][]map[string]interface{}
	if err := json.Unmarshal(recBoard.Body.Bytes(), &board); err != nil {
		t.Fatal(err)
	}
	if len(board["top_creators"]) == 0 || len(board["top_speedrunners"]) == 0 || len(board["top_levels"]) == 0 {
		t.Fatalf("expected non-empty global leaderboards: %+v", board)
	}

	adminHeaders := map[string]string{"Authorization": "Bearer " + adminTok}

	recUsers := doReq(s, "GET", "/g/v1/admin/users?search=WebRunner", nil, adminHeaders)
	if recUsers.Code != http.StatusOK || !strings.Contains(recUsers.Body.String(), playerID) {
		t.Fatalf("admin/users failed (%d): %s", recUsers.Code, recUsers.Body.String())
	}

	recRename := doReq(s, "POST", "/g/v1/admin/rename_user", strings.NewReader(`{"user_id":"`+playerID+`","user_name":"RenamedRunner"}`), adminHeaders)
	if recRename.Code != http.StatusOK || !strings.Contains(recRename.Body.String(), "RenamedRunner") {
		t.Fatalf("admin/rename_user failed (%d): %s", recRename.Code, recRename.Body.String())
	}

	recCos := doReq(s, "POST", "/g/v1/admin/cosmetic", strings.NewReader(`{"user_id":"`+playerID+`","item_id":"head/hat/crown_royal","action":"give"}`), adminHeaders)
	if recCos.Code != http.StatusOK || !strings.Contains(recCos.Body.String(), "head/hat/crown_royal") {
		t.Fatalf("admin/cosmetic give failed (%d): %s", recCos.Code, recCos.Body.String())
	}

	recBan := doReq(s, "POST", "/g/v1/admin/ban_user", strings.NewReader(`{"user_id":"`+playerID+`","banned":true,"reason":"Testing ban"}`), adminHeaders)
	if recBan.Code != http.StatusOK {
		t.Fatalf("admin/ban_user failed (%d): %s", recBan.Code, recBan.Body.String())
	}
	if banned, _, _ := s.isUserCurrentlyBanned(playerID); !banned {
		t.Fatalf("expected user to be banned")
	}

	recUnban := doReq(s, "POST", "/g/v1/admin/ban_user", strings.NewReader(`{"user_id":"`+playerID+`","banned":false}`), adminHeaders)
	if recUnban.Code != http.StatusOK {
		t.Fatalf("admin/ban_user unban failed (%d): %s", recUnban.Code, recUnban.Body.String())
	}
	if banned, _, _ := s.isUserCurrentlyBanned(playerID); banned {
		t.Fatalf("expected user to be unbanned")
	}

	recFile := doReq(s, "GET", "/g/v1/cosmetic_file/head/hat/crown_royal.sgm", nil, nil)
	if recFile.Code != http.StatusOK || recFile.Body.String() != "sgm" {
		t.Fatalf("cosmetic_file failed (%d): %q", recFile.Code, recFile.Body.String())
	}
	recTrav := doReq(s, "GET", "/g/v1/cosmetic_file/../../etc/passwd.sgm", nil, nil)
	if recTrav.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on traversal, got %d", recTrav.Code)
	}
}

func TestModerationActionAndInfo(t *testing.T) {
	s, _ := newTestServer(t)
	modID, modTok := registerUser(t, s, "ModUser", "password123")
	targetID, targetTok := registerUser(t, s, "TargetUser", "password123")

	recDenied := doReq(s, "POST", "/g/v1/moderation_action/"+targetID+"?access_token="+url.QueryEscape(modTok), strings.NewReader(`{"type":"warning","message":"Stop griefing"}`), nil)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-mod, got %d", recDenied.Code)
	}

	_, _ = s.db.Exec("UPDATE users SET is_moderator = 1 WHERE user_id = ?", modID)

	recWarn := doReq(s, "POST", "/g/v1/moderation_action/"+targetID+"?access_token="+url.QueryEscape(modTok), strings.NewReader(`{"type":"warning","message":"Watch your language","duration":3600}`), nil)
	if recWarn.Code != http.StatusOK {
		t.Fatalf("expected 200 issuing warning, got %d: %s", recWarn.Code, recWarn.Body.String())
	}

	recInfo := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(targetTok), nil, nil)
	if recInfo.Code != http.StatusOK {
		t.Fatalf("get_user_info failed (%d)", recInfo.Code)
	}
	var info UserInfo
	_ = json.Unmarshal(recInfo.Body.Bytes(), &info)
	if info.ModerationInfo == nil || info.ModerationInfo["type"] != "warning" || info.ModerationInfo["message"] != "Watch your language" {
		t.Fatalf("expected warning moderation_info, got %#v", info.ModerationInfo)
	}

	recClear := doReq(s, "POST", "/g/v1/moderation_action/"+targetID+"?access_token="+url.QueryEscape(modTok), strings.NewReader(`{"type":"clear"}`), nil)
	if recClear.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing moderation, got %d", recClear.Code)
	}
	recInfoAfter := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(targetTok), nil, nil)
	var infoAfter UserInfo
	_ = json.Unmarshal(recInfoAfter.Body.Bytes(), &infoAfter)
	if infoAfter.ModerationInfo != nil {
		t.Fatalf("expected cleared moderation_info, got %#v", infoAfter.ModerationInfo)
	}

	s.botSecret = "test-bot-secret"
	botHeaders := map[string]string{"X-Bot-Secret": "test-bot-secret"}
	recBotWarn := doReq(s, "POST", "/g/v1/bot/moderate_user", strings.NewReader(`{"user":"TargetUser","type":"warning","duration":"2h","message":"Bot warning","moderator":"AdminMod"}`), botHeaders)
	if recBotWarn.Code != http.StatusOK {
		t.Fatalf("bot moderate_user failed (%d): %s", recBotWarn.Code, recBotWarn.Body.String())
	}
	recInfoBot := doReq(s, "GET", "/g/v1/get_user_info?access_token="+url.QueryEscape(targetTok), nil, nil)
	var infoBot UserInfo
	_ = json.Unmarshal(recInfoBot.Body.Bytes(), &infoBot)
	if infoBot.ModerationInfo == nil || infoBot.ModerationInfo["type"] != "warning" || infoBot.ModerationInfo["message"] != "Bot warning" {
		t.Fatalf("expected bot warning moderation_info, got %#v", infoBot.ModerationInfo)
	}
}

func TestFeaturedLevelAndStatusConfig(t *testing.T) {
	s, _ := newTestServer(t)
	s.botSecret = "test-bot-secret"
	botHeaders := map[string]string{"X-Bot-Secret": "test-bot-secret"}

	uid, tok := registerUser(t, s, "Builder", "password123")
	lvlID := publishTestLevel(t, s, uid, tok, "Featured Map Test")

	recSetFeat := doReq(s, "POST", "/g/v1/bot/featured_level", strings.NewReader(`{"level_id":"`+lvlID+`","note":"Weekly Pick","moderator":"AdminMod"}`), botHeaders)
	if recSetFeat.Code != http.StatusOK {
		t.Fatalf("bot featured_level failed (%d): %s", recSetFeat.Code, recSetFeat.Body.String())
	}

	recGetFeat := doReq(s, "GET", "/g/v1/featured_level", nil, nil)
	if recGetFeat.Code != http.StatusOK || !strings.Contains(recGetFeat.Body.String(), "Featured Map Test") || !strings.Contains(recGetFeat.Body.String(), "Weekly Pick") {
		t.Fatalf("expected featured level response, got (%d): %s", recGetFeat.Code, recGetFeat.Body.String())
	}

	recStatusCfg := doReq(s, "POST", "/g/v1/bot/status_config", strings.NewReader(`{"headline":"Weekend Event Live","motd":"Double fun","moderator":"AdminMod"}`), botHeaders)
	if recStatusCfg.Code != http.StatusOK {
		t.Fatalf("bot status_config failed (%d): %s", recStatusCfg.Code, recStatusCfg.Body.String())
	}

	recStatus := doReq(s, "GET", "/s/v1/status", nil, nil)
	if recStatus.Code != http.StatusOK || !strings.Contains(recStatus.Body.String(), "Weekend Event Live") || !strings.Contains(recStatus.Body.String(), "Double fun") {
		t.Fatalf("expected custom status in /s/v1/status, got (%d): %s", recStatus.Code, recStatus.Body.String())
	}

	recMetrics := doReq(s, "GET", "/g/v1/metrics?hours=24", nil, nil)
	if recMetrics.Code != http.StatusOK || !strings.Contains(recMetrics.Body.String(), "Weekend Event Live") {
		t.Fatalf("expected custom status in /g/v1/metrics, got (%d): %s", recMetrics.Code, recMetrics.Body.String())
	}
}

func TestWorldRecordAlertsAndPlayerLookup(t *testing.T) {
	s, _ := newTestServer(t)
	uid1, tok1 := registerUser(t, s, "RunnerOne", "password123")
	_, tok2 := registerUser(t, s, "RunnerTwo", "password123")
	lvlID := publishTestLevel(t, s, uid1, tok1, "WR Track")

	rec1 := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok1), strings.NewReader(`{"best_time":12.50}`), nil)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first play failed (%d)", rec1.Code)
	}
	rec2 := doReq(s, "POST", "/g/v1/play/"+lvlID+"?access_token="+url.QueryEscape(tok2), strings.NewReader(`{"best_time":10.25}`), nil)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second play failed (%d)", rec2.Code)
	}

	recBoard := doReq(s, "GET", "/g/v1/global_leaderboards", nil, nil)
	if recBoard.Code != http.StatusOK || !strings.Contains(recBoard.Body.String(), "RunnerTwo") || !strings.Contains(recBoard.Body.String(), "RunnerOne") {
		t.Fatalf("expected recent_world_records in global_leaderboards, got (%d): %s", recBoard.Code, recBoard.Body.String())
	}

	recProf := doReq(s, "GET", "/g/v1/player_profile?user=RunnerTwo", nil, nil)
	if recProf.Code != http.StatusOK || !strings.Contains(recProf.Body.String(), "RunnerTwo") {
		t.Fatalf("expected player_profile lookup by username, got (%d): %s", recProf.Code, recProf.Body.String())
	}
}

func TestLevelDownloadOptIn(t *testing.T) {
	s, _ := newTestServer(t)
	uid1, tok1 := registerUser(t, s, "CreatorUser", "password123")
	_, tok2 := registerUser(t, s, "OtherUser", "password123")
	lvlID := publishTestLevel(t, s, uid1, tok1, "Protected Map")

	recPlayDl := doReq(s, "GET", "/g/v1/download/"+lvlID, nil, nil)
	if recPlayDl.Code != http.StatusOK {
		t.Fatalf("expected 200 on normal play/view download, got %d", recPlayDl.Code)
	}

	recAttachBlocked := doReq(s, "GET", "/g/v1/download/"+lvlID+"?attachment=1&access_token="+url.QueryEscape(tok2), nil, nil)
	if recAttachBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on attachment download before creator enables it, got %d", recAttachBlocked.Code)
	}

	recNonOwnerToggle := doReq(s, "POST", "/g/v1/set_level_download/"+lvlID+"?access_token="+url.QueryEscape(tok2), strings.NewReader(`{"enabled":true}`), nil)
	if recNonOwnerToggle.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when non-owner toggles download, got %d", recNonOwnerToggle.Code)
	}

	recOwnerToggle := doReq(s, "POST", "/g/v1/set_level_download/"+lvlID+"?access_token="+url.QueryEscape(tok1), strings.NewReader(`{"enabled":true}`), nil)
	if recOwnerToggle.Code != http.StatusOK {
		t.Fatalf("expected 200 when owner enables download, got %d: %s", recOwnerToggle.Code, recOwnerToggle.Body.String())
	}

	recAttachOk := doReq(s, "GET", "/g/v1/download/"+lvlID+"?attachment=1&access_token="+url.QueryEscape(tok2), nil, nil)
	if recAttachOk.Code != http.StatusOK {
		t.Fatalf("expected 200 on attachment download after creator enables it, got %d", recAttachOk.Code)
	}
}

func TestGripsBestLevels1Category(t *testing.T) {
	s, _ := newTestServer(t)
	uid, tok := registerUser(t, s, "Builder", "password123")
	publishTestLevel(t, s, uid, tok, "GBL1 Epic Climb")
	publishTestLevel(t, s, uid, tok, "Regular Map")

	recBrowser := doReq(s, "GET", "/g/v1/get_level_browser", nil, nil)
	if recBrowser.Code != http.StatusOK || !strings.Contains(recBrowser.Body.String(), "Grips Best Levels 1") || !strings.Contains(recBrowser.Body.String(), `"gbl1"`) {
		t.Fatalf("expected Grips Best Levels 1 section in get_level_browser, got (%d): %s", recBrowser.Code, recBrowser.Body.String())
	}

	recList := doReq(s, "GET", "/g/v1/list?type=gbl1", nil, nil)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "GBL1 Epic Climb") || strings.Contains(recList.Body.String(), "Regular Map") {
		t.Fatalf("expected only GBL1 levels in list?type=gbl1, got (%d): %s", recList.Code, recList.Body.String())
	}
}
