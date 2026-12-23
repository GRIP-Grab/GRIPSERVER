package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

func genHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func parseBoolFlagValue(v string) (int, error) {
	switch strings.TrimSpace(v) {
	case "0":
		return 0, nil
	case "1":
		return 1, nil
	default:
		return 0, fmt.Errorf("value must be 0 or 1")
	}
}

func validateUsername(input string) (string, bool) {
	trimmed := strings.TrimSpace(input)
	if len(trimmed) < 3 || len(trimmed) > 24 {
		return "", false
	}
	if strings.HasPrefix(strings.ToUpper(trimmed), "LINK-") {
		return "", false
	}
	for _, r := range trimmed {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == ' ') {
			return "", false
		}
	}
	return trimmed, true
}

func resolveDBPath(explicit string) (string, string, error) {
	if strings.TrimSpace(explicit) == "" {
		explicit = strings.TrimSpace(os.Getenv("GRAB_DB_PATH"))
	}
	if strings.TrimSpace(explicit) != "" {
		absDB, err := filepath.Abs(explicit)
		if err != nil {
			return "", "", err
		}
		info, err := os.Stat(absDB)
		if err != nil || info.IsDir() {
			return "", "", fmt.Errorf("database file not found at %s", absDB)
		}
		parent := filepath.Dir(absDB)
		rootDir := parent
		if filepath.Base(parent) == "server_data" {
			rootDir = filepath.Dir(parent)
		}
		return rootDir, absDB, nil
	}

	var candidates []string
	if wd, err := os.Getwd(); err == nil && wd != "" {
		candidates = append(candidates, wd, filepath.Dir(wd), filepath.Dir(filepath.Dir(wd)))
	}
	if exePath, err := os.Executable(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		candidates = append(candidates, exeDir, filepath.Dir(exeDir), filepath.Dir(filepath.Dir(exeDir)))
	}
	if homeDir, err := os.UserHomeDir(); err == nil && homeDir != "" {
		candidates = append(candidates, filepath.Join(homeDir, "grip"), homeDir)
	}

	seen := make(map[string]bool)
	for _, cand := range candidates {
		absCand, err := filepath.Abs(cand)
		if err != nil || seen[absCand] {
			continue
		}
		seen[absCand] = true
		dbPath := filepath.Join(absCand, "server_data", "grab_server.db")
		if info, err := os.Stat(dbPath); err == nil && !info.IsDir() {
			return absCand, dbPath, nil
		}
	}

	return "", "", fmt.Errorf("database not found in server_data/grab_server.db (pass -db <path>)")
}

func main() {
	dbFlag := flag.String("db", "", "Explicit path to grab_server.db")
	listCmd := flag.Bool("list", false, "List all registered players")
	grantAdmin := flag.String("admin", "", "Grant/revoke admin to User ID (e.g. -admin usr_xxx=1 or usr_xxx=0)")
	grantMod := flag.String("mod", "", "Grant/revoke mod to User ID (e.g. -mod usr_xxx=1 or usr_xxx=0)")
	grantVerified := flag.String("verified", "", "Grant/revoke verified creator badge (e.g. -verified usr_xxx=1 or usr_xxx=0)")
	banUser := flag.String("ban", "", "Ban/unban User ID (e.g. -ban usr_xxx=1 or usr_xxx=0)")
	setName := flag.String("name", "", "Rename user (e.g. -name usr_xxx=NewName)")
	deleteUser := flag.String("delete", "", "Delete user and all their data (e.g. -delete usr_xxx)")
	linkUsers := flag.String("link", "", "Merge two users (e.g. -link keep_usr_id=merge_usr_id)")
	unmergeUser := flag.String("unmerge", "", "Split extra linked identities out of a user (e.g. -unmerge usr_xxx)")
	giveCosmetic := flag.String("give-cosmetic", "", "Grant cosmetic to User ID (e.g. -give-cosmetic usr_xxx=head/hat/crown_royal)")
	takeCosmetic := flag.String("take-cosmetic", "", "Revoke cosmetic from User ID (e.g. -take-cosmetic usr_xxx=head/hat/crown_royal)")
	listCosmetics := flag.Bool("list-cosmetics", false, "List all available cosmetic IDs on disk")
	backupDB := flag.String("backup", "", "Create a safe online SQLite backup (e.g. -backup /path/to/backup.db)")
	flag.Parse()

	rootDir, dbPath, err := resolveDBPath(*dbFlag)
	if err != nil {
		log.Fatalf("%v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatalf("Failed connecting to database at %s: %v", dbPath, err)
	}
	defer db.Close()

	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=5000;"); err != nil {
		log.Fatalf("Failed setting busy_timeout: %v", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON;"); err != nil {
		log.Fatalf("Failed setting foreign_keys: %v", err)
	}

	if *listCmd {
		rows, err := db.Query(`
			SELECT u.user_id, u.user_name, u.is_admin, u.is_moderator, COALESCE(u.is_verified_creator, 0), u.is_banned,
				(SELECT COUNT(*) FROM user_identities ui WHERE ui.user_id = u.user_id)
			FROM users u ORDER BY u.created_at ASC
		`)
		if err != nil {
			log.Fatalf("Query failed: %v", err)
		}
		defer rows.Close()

		fmt.Printf("%-24s %-20s %-6s %-6s %-8s %-6s %-8s\n", "USER ID", "NAME", "ADMIN", "MOD", "VERIFIED", "BAN", "LINKED")
		fmt.Println("------------------------------------------------------------------------------------")
		for rows.Next() {
			var uid, name string
			var admin, mod, ver, banned, linked int
			if err := rows.Scan(&uid, &name, &admin, &mod, &ver, &banned, &linked); err == nil {
				fmt.Printf("%-24s %-20s %-6d %-6d %-8d %-6d %-8d\n", uid, name, admin, mod, ver, banned, linked)
			}
		}
		return
	}

	if *grantAdmin != "" {
		parts := strings.SplitN(*grantAdmin, "=", 2)
		if len(parts) != 2 {
			log.Fatalf("Usage: -admin usr_xxx=1 (or 0)")
		}
		val, err := parseBoolFlagValue(parts[1])
		if err != nil {
			log.Fatalf("Invalid value for -admin: %v", err)
		}
		res, err := db.Exec("UPDATE users SET is_admin = ? WHERE user_id = ?", val, strings.TrimSpace(parts[0]))
		if err != nil {
			log.Fatalf("Failed updating admin: %v", err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			log.Fatalf("User not found: %s", parts[0])
		}
		fmt.Printf("Updated %s is_admin to %d\n", parts[0], val)
		return
	}

	if *grantMod != "" {
		parts := strings.SplitN(*grantMod, "=", 2)
		if len(parts) != 2 {
			log.Fatalf("Usage: -mod usr_xxx=1 (or 0)")
		}
		val, err := parseBoolFlagValue(parts[1])
		if err != nil {
			log.Fatalf("Invalid value for -mod: %v", err)
		}
		res, err := db.Exec("UPDATE users SET is_moderator = ? WHERE user_id = ?", val, strings.TrimSpace(parts[0]))
		if err != nil {
			log.Fatalf("Failed updating mod: %v", err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			log.Fatalf("User not found: %s", parts[0])
		}
		fmt.Printf("Updated %s is_moderator to %d\n", parts[0], val)
		return
	}

	if *grantVerified != "" {
		parts := strings.SplitN(*grantVerified, "=", 2)
		if len(parts) != 2 {
			log.Fatalf("Usage: -verified usr_xxx=1 (or 0)")
		}
		val, err := parseBoolFlagValue(parts[1])
		if err != nil {
			log.Fatalf("Invalid value for -verified: %v", err)
		}
		res, err := db.Exec("UPDATE users SET is_verified_creator = ? WHERE user_id = ?", val, strings.TrimSpace(parts[0]))
		if err != nil {
			log.Fatalf("Failed updating verified status: %v", err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			log.Fatalf("User not found: %s", parts[0])
		}
		fmt.Printf("Updated %s is_verified_creator to %d\n", parts[0], val)
		return
	}

	if *banUser != "" {
		parts := strings.SplitN(*banUser, "=", 2)
		if len(parts) != 2 {
			log.Fatalf("Usage: -ban usr_xxx=1 (or 0)")
		}
		val, err := parseBoolFlagValue(parts[1])
		if err != nil {
			log.Fatalf("Invalid value for -ban: %v", err)
		}
		uid := strings.TrimSpace(parts[0])
		tx, err := db.Begin()
		if err != nil {
			log.Fatalf("Failed beginning transaction: %v", err)
		}
		res, err := tx.Exec("UPDATE users SET is_banned = ? WHERE user_id = ?", val, uid)
		if err != nil {
			_ = tx.Rollback()
			log.Fatalf("Failed updating ban status: %v", err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			_ = tx.Rollback()
			log.Fatalf("User not found: %s", uid)
		}
		if val == 1 {
			if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", uid); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Failed revoking sessions: %v", err)
			}
		}
		if err := tx.Commit(); err != nil {
			log.Fatalf("Failed committing ban update: %v", err)
		}
		fmt.Printf("Updated %s is_banned to %d\n", uid, val)
		return
	}

	if *setName != "" {
		parts := strings.SplitN(*setName, "=", 2)
		if len(parts) != 2 {
			log.Fatalf("Usage: -name usr_xxx=NewName")
		}
		uid := strings.TrimSpace(parts[0])
		cleanName, ok := validateUsername(parts[1])
		if !ok {
			log.Fatalf("Invalid username (must be 3 to 24 valid characters)")
		}
		res, err := db.Exec("UPDATE users SET user_name = ?, username_lower = ? WHERE user_id = ?", cleanName, strings.ToLower(cleanName), uid)
		if err != nil {
			log.Fatalf("Failed updating name: %v", err)
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			log.Fatalf("User not found: %s", uid)
		}
		fmt.Printf("Updated %s user_name to %s\n", uid, cleanName)
		return
	}

	if *deleteUser != "" {
		uid := strings.TrimSpace(*deleteUser)
		levelsDir := filepath.Join(rootDir, "server_data", "levels")
		tx, err := db.Begin()
		if err != nil {
			log.Fatalf("Failed starting transaction: %v", err)
		}

		rows, err := tx.Query("SELECT identifier, file_path FROM levels WHERE user_id = ?", uid)
		if err != nil {
			_ = tx.Rollback()
			log.Fatalf("Failed querying user levels: %v", err)
		}
		var levelIDs []string
		var files []string
		for rows.Next() {
			var lid, fp string
			if rows.Scan(&lid, &fp) == nil {
				levelIDs = append(levelIDs, lid)
				files = append(files, fp)
			}
		}
		rows.Close()

		for _, lid := range levelIDs {
			for _, q := range []string{
				"DELETE FROM favorites WHERE level_id = ?",
				"DELETE FROM level_plays WHERE level_id = ?",
				"DELETE FROM level_ratings WHERE level_id = ?",
			} {
				if _, err := tx.Exec(q, lid); err != nil {
					_ = tx.Rollback()
					log.Fatalf("Failed cleaning level refs: %v", err)
				}
			}
			if _, err := tx.Exec("DELETE FROM reports WHERE target_type = 'level' AND target_id = ?", lid); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Failed cleaning level reports: %v", err)
			}
		}

		for _, q := range []string{
			"DELETE FROM levels WHERE user_id = ?",
			"DELETE FROM sessions WHERE user_id = ?",
			"DELETE FROM user_identities WHERE user_id = ?",
			"DELETE FROM favorites WHERE user_id = ?",
			"DELETE FROM level_plays WHERE user_id = ?",
			"DELETE FROM level_ratings WHERE user_id = ?",
			"DELETE FROM link_codes WHERE target_user_id = ?",
		} {
			if _, err := tx.Exec(q, uid); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Failed deleting user data: %v", err)
			}
		}
		if _, err := tx.Exec("DELETE FROM reports WHERE reporter_id = ? OR (target_type = 'user' AND target_id = ?)", uid, uid); err != nil {
			_ = tx.Rollback()
			log.Fatalf("Failed deleting user reports: %v", err)
		}

		res, err := tx.Exec("DELETE FROM users WHERE user_id = ?", uid)
		if err != nil {
			_ = tx.Rollback()
			log.Fatalf("Failed deleting user: %v", err)
		}
		n, _ := res.RowsAffected()
		if err := tx.Commit(); err != nil {
			log.Fatalf("Failed committing user deletion: %v", err)
		}

		for _, fp := range files {
			fn := filepath.Base(fp)
			if strings.HasSuffix(fn, ".level") {
				_ = os.Remove(filepath.Join(levelsDir, fn))
			}
		}

		fmt.Printf("Deleted user %s (rows removed: %d)\n", uid, n)
		return
	}

	if *linkUsers != "" {
		parts := strings.SplitN(*linkUsers, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == strings.TrimSpace(parts[1]) {
			log.Fatalf("Usage: -link keep_usr_id=merge_usr_id")
		}
		keepID, mergeID := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		tx, err := db.Begin()
		if err != nil {
			log.Fatalf("Transaction failed: %v", err)
		}

		var targetPw, targetLower, targetOwnedStr string
		if err := tx.QueryRow("SELECT COALESCE(password_hash, ''), COALESCE(username_lower, ''), COALESCE(owned_products, '[]') FROM users WHERE user_id = ?", keepID).Scan(&targetPw, &targetLower, &targetOwnedStr); err != nil {
			_ = tx.Rollback()
			log.Fatalf("Target user not found (%s): %v", keepID, err)
		}
		var srcPw, srcLower, srcOwnedStr string
		var srcAdmin, srcMod, srcBanned, srcVerified int
		if err := tx.QueryRow("SELECT COALESCE(password_hash, ''), COALESCE(username_lower, ''), COALESCE(owned_products, '[]'), is_admin, is_moderator, is_banned, COALESCE(is_verified_creator, 0) FROM users WHERE user_id = ?", mergeID).Scan(&srcPw, &srcLower, &srcOwnedStr, &srcAdmin, &srcMod, &srcBanned, &srcVerified); err != nil {
			_ = tx.Rollback()
			log.Fatalf("Source user not found (%s): %v", mergeID, err)
		}

		for _, step := range []struct {
			q    string
			args []interface{}
		}{
			{"INSERT OR IGNORE INTO user_identities (service_type, service_token_hash, user_id, created_at) SELECT service_type, service_token_hash, user_id, created_at FROM users WHERE user_id = ? AND service_token_hash IS NOT NULL AND service_token_hash != ''", []interface{}{keepID}},
			{"INSERT OR IGNORE INTO user_identities (service_type, service_token_hash, user_id, created_at) SELECT service_type, service_token_hash, ?, created_at FROM users WHERE user_id = ? AND service_token_hash IS NOT NULL AND service_token_hash != ''", []interface{}{keepID, mergeID}},
			{"UPDATE user_identities SET user_id = ? WHERE user_id = ?", []interface{}{keepID, mergeID}},
			{"DELETE FROM sessions WHERE user_id = ?", []interface{}{mergeID}},
			{"UPDATE levels SET user_id = ? WHERE user_id = ?", []interface{}{keepID, mergeID}},
			{"INSERT OR IGNORE INTO favorites (user_id, level_id) SELECT ?, level_id FROM favorites WHERE user_id = ?", []interface{}{keepID, mergeID}},
			{"DELETE FROM favorites WHERE user_id = ?", []interface{}{mergeID}},
			{`INSERT INTO level_plays (level_id, user_id, play_count, finish_count, best_time, updated_at)
			  SELECT level_id, ?, play_count, finish_count, best_time, updated_at FROM level_plays WHERE user_id = ?
			  ON CONFLICT(level_id, user_id) DO UPDATE SET
				play_count = level_plays.play_count + excluded.play_count,
				finish_count = level_plays.finish_count + excluded.finish_count,
				best_time = CASE
					WHEN level_plays.best_time IS NULL OR level_plays.best_time <= 0 THEN excluded.best_time
					WHEN excluded.best_time IS NULL OR excluded.best_time <= 0 THEN level_plays.best_time
					WHEN excluded.best_time < level_plays.best_time THEN excluded.best_time
					ELSE level_plays.best_time
				END,
				updated_at = MAX(level_plays.updated_at, excluded.updated_at)`, []interface{}{keepID, mergeID}},
			{"DELETE FROM level_plays WHERE user_id = ?", []interface{}{mergeID}},
			{"INSERT OR IGNORE INTO level_ratings (level_id, user_id, liked, updated_at) SELECT level_id, ?, liked, updated_at FROM level_ratings WHERE user_id = ?", []interface{}{keepID, mergeID}},
			{"DELETE FROM level_ratings WHERE user_id = ?", []interface{}{mergeID}},
			{"UPDATE reports SET reporter_id = ? WHERE reporter_id = ?", []interface{}{keepID, mergeID}},
			{"UPDATE reports SET target_id = ? WHERE target_type = 'user' AND target_id = ?", []interface{}{keepID, mergeID}},
			{"DELETE FROM link_codes WHERE target_user_id = ?", []interface{}{mergeID}},
			{"DELETE FROM users WHERE user_id = ?", []interface{}{mergeID}},
		} {
			if _, err := tx.Exec(step.q, step.args...); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Merge failed: %v", err)
			}
		}

		newPw := targetPw
		if newPw == "" && srcPw != "" {
			newPw = srcPw
		}
		newLower := targetLower
		if newLower == "" && srcLower != "" {
			newLower = srcLower
		}
		var tOwned, sOwned []string
		_ = json.Unmarshal([]byte(targetOwnedStr), &tOwned)
		_ = json.Unmarshal([]byte(srcOwnedStr), &sOwned)
		ownedMap := make(map[string]bool)
		var mergedOwned []string
		for _, list := range [][]string{tOwned, sOwned} {
			for _, id := range list {
				id = strings.TrimSpace(id)
				if id != "" && !ownedMap[id] {
					ownedMap[id] = true
					mergedOwned = append(mergedOwned, id)
				}
			}
		}
		sort.Strings(mergedOwned)
		if mergedOwned == nil {
			mergedOwned = []string{}
		}
		mergedOwnedJSON, _ := json.Marshal(mergedOwned)

		if _, err := tx.Exec(`
			UPDATE users SET
				is_admin = MAX(is_admin, ?),
				is_moderator = MAX(is_moderator, ?),
				is_banned = MAX(is_banned, ?),
				is_verified_creator = MAX(COALESCE(is_verified_creator, 0), ?),
				password_hash = CASE WHEN ? != '' THEN ? ELSE password_hash END,
				username_lower = CASE WHEN ? != '' THEN ? ELSE username_lower END,
				owned_products = ?
			WHERE user_id = ?
		`, srcAdmin, srcMod, srcBanned, srcVerified, newPw, newPw, newLower, newLower, string(mergedOwnedJSON), keepID); err != nil {
			_ = tx.Rollback()
			log.Fatalf("Merge failed updating target: %v", err)
		}

		if err := tx.Commit(); err != nil {
			log.Fatalf("Merge failed: %v", err)
		}
		fmt.Printf("Merged %s into %s\n", mergeID, keepID)
		return
	}

	if *unmergeUser != "" {
		uid := strings.TrimSpace(*unmergeUser)
		var primaryHash string
		if err := db.QueryRow("SELECT COALESCE(service_token_hash, '') FROM users WHERE user_id = ?", uid).Scan(&primaryHash); err != nil {
			log.Fatalf("User not found: %v", err)
		}
		rows, err := db.Query("SELECT service_type, service_token_hash FROM user_identities WHERE user_id = ? AND service_token_hash != ?", uid, primaryHash)
		if err != nil {
			log.Fatalf("Query failed: %v", err)
		}
		type ident struct{ svc, hash string }
		var extras []ident
		for rows.Next() {
			var it ident
			if rows.Scan(&it.svc, &it.hash) == nil {
				extras = append(extras, it)
			}
		}
		rows.Close()
		if len(extras) == 0 {
			fmt.Println("No extra linked identities to unmerge.")
			return
		}

		tx, err := db.Begin()
		if err != nil {
			log.Fatalf("Transaction failed: %v", err)
		}
		if _, err := tx.Exec("DELETE FROM sessions WHERE user_id = ?", uid); err != nil {
			_ = tx.Rollback()
			log.Fatalf("Failed revoking sessions: %v", err)
		}

		var created []struct{ svc, newUID string }
		for _, it := range extras {
			newUID := "usr_" + genHex(8)
			newName := "Player_" + newUID[4:8]
			if _, err := tx.Exec("INSERT INTO users (user_id, service_type, service_token_hash, user_name, username_lower, is_admin, is_moderator, is_banned, customizations, created_at) VALUES (?, ?, ?, ?, ?, 0, 0, 0, '{}', ?)", newUID, it.svc, it.hash, newName, strings.ToLower(newName), time.Now().Unix()); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Failed creating unmerged user: %v", err)
			}
			if _, err := tx.Exec("UPDATE user_identities SET user_id = ? WHERE service_token_hash = ?", newUID, it.hash); err != nil {
				_ = tx.Rollback()
				log.Fatalf("Failed reassigning identity: %v", err)
			}
			created = append(created, struct{ svc, newUID string }{it.svc, newUID})
		}

		if err := tx.Commit(); err != nil {
			log.Fatalf("Unmerge commit failed: %v", err)
		}
		for _, item := range created {
			fmt.Printf("Unmerged identity (%s) into new user %s\n", item.svc, item.newUID)
		}
		return
	}

	if *giveCosmetic != "" {
		parts := strings.SplitN(*giveCosmetic, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			log.Fatalf("Usage: -give-cosmetic usr_xxx=head/hat/crown_royal")
		}
		uid, itemID := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		var ownedStr string
		if err := db.QueryRow("SELECT COALESCE(owned_products, '[]') FROM users WHERE user_id = ?", uid).Scan(&ownedStr); err != nil {
			log.Fatalf("User not found: %s", uid)
		}
		var owned []string
		_ = json.Unmarshal([]byte(ownedStr), &owned)
		found := false
		for _, id := range owned {
			if id == itemID {
				found = true
				break
			}
		}
		if !found {
			owned = append(owned, itemID)
		}
		sort.Strings(owned)
		b, _ := json.Marshal(owned)
		if _, err := db.Exec("UPDATE users SET owned_products = ? WHERE user_id = ?", string(b), uid); err != nil {
			log.Fatalf("Failed granting cosmetic: %v", err)
		}
		fmt.Printf("Granted %s to %s\n", itemID, uid)
		return
	}

	if *takeCosmetic != "" {
		parts := strings.SplitN(*takeCosmetic, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			log.Fatalf("Usage: -take-cosmetic usr_xxx=head/hat/crown_royal")
		}
		uid, itemID := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		var ownedStr string
		if err := db.QueryRow("SELECT COALESCE(owned_products, '[]') FROM users WHERE user_id = ?", uid).Scan(&ownedStr); err != nil {
			log.Fatalf("User not found: %s", uid)
		}
		var owned []string
		_ = json.Unmarshal([]byte(ownedStr), &owned)
		filtered := make([]string, 0, len(owned))
		for _, id := range owned {
			if id != itemID {
				filtered = append(filtered, id)
			}
		}
		b, _ := json.Marshal(filtered)
		if _, err := db.Exec("UPDATE users SET owned_products = ? WHERE user_id = ?", string(b), uid); err != nil {
			log.Fatalf("Failed revoking cosmetic: %v", err)
		}
		fmt.Printf("Revoked %s from %s\n", itemID, uid)
		return
	}

	if *listCosmetics {
		cosBase := strings.TrimSpace(os.Getenv("GRAB_COSMETICS_DIR"))
		if cosBase == "" {
			for _, cand := range []string{
				filepath.Join(rootDir, "cosmetics"),
				filepath.Join(rootDir, "grab-windows_independent", "Resources", "cosmetics"),
			} {
				if info, err := os.Stat(cand); err == nil && info.IsDir() {
					cosBase = cand
					break
				}
			}
		}
		if cosBase == "" {
			log.Fatalf("Cosmetics folder not found in %s/cosmetics or grab-windows_independent/Resources/cosmetics", rootDir)
		}
		subFolders := []string{"head/head", "head/hat", "head/glasses", "grapple/hook", "checkpoint", "hand"}
		var all []string
		for _, sf := range subFolders {
			entries, err := os.ReadDir(filepath.Join(cosBase, filepath.FromSlash(sf)))
			if err != nil {
				continue
			}
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(e.Name(), ".sgm") {
					all = append(all, sf+"/"+strings.TrimSuffix(e.Name(), ".sgm"))
				}
			}
		}
		sort.Strings(all)
		for _, id := range all {
			fmt.Println(id)
		}
		fmt.Printf("Total: %d cosmetics\n", len(all))
		return
	}

	if *backupDB != "" {
		dest, err := filepath.Abs(strings.TrimSpace(*backupDB))
		if err != nil || dest == "" {
			log.Fatalf("Invalid backup path")
		}
		_ = os.Remove(dest)
		if _, err := db.Exec("VACUUM INTO ?", dest); err != nil {
			log.Fatalf("Backup failed: %v", err)
		}
		fmt.Printf("Backup written to %s\n", dest)
		return
	}

	flag.Usage()
}
