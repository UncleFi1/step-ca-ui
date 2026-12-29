package handlers

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"step-ui/le"
)

type backupManifest struct {
	Format     string            `json:"format"`
	CreatedAt  string            `json:"created_at"`
	Version    string            `json:"version"`
	BuildDate  string            `json:"build_date"`
	GitCommit  string            `json:"git_commit"`
	Hostname   string            `json:"hostname"`
	Database   map[string]string `json:"database"`
	Components []backupComponent `json:"components"`
	RestoreDoc string            `json:"restore_doc"`
}

type backupComponent struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

func (h *Handler) AdminBackupGet(w http.ResponseWriter, r *http.Request) {
	h.render(w, "admin_backup", h.base(w, r, "admin_backup"))
}

func (h *Handler) AdminBackupDownload(w http.ResponseWriter, r *http.Request) {
	if !h.requireCSRF(w, r, "/admin/backup") {
		return
	}

	bundle, filename, err := h.buildBackupBundle(r.Context())
	if err != nil {
		log.Printf("backup: %v", err)
		h.auditSecurity(r, "backup.failed")
		h.flash(w, r, "err", "Не удалось создать backup: "+err.Error())
		http.Redirect(w, r, "/admin/backup", http.StatusSeeOther)
		return
	}
	defer os.RemoveAll(filepath.Dir(bundle))

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	h.auditSecurity(r, "backup.download filename="+filename)
	http.ServeFile(w, r, bundle)
}

// buildBackupBundle собирает архив целиком или возвращает ошибку: о том, что в
// бэкапе нет базы или ключей CA, нельзя узнать только при восстановлении.
func (h *Handler) buildBackupBundle(ctx context.Context) (bundlePath, bundleName string, err error) {
	ts := time.Now().UTC().Format("20060102T150405Z")
	tmp, err := os.MkdirTemp("", "step-ui-backup-*")
	if err != nil {
		return "", "", err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(tmp)
		}
	}()

	manifest := backupManifest{
		Format:     "step-ca-ui-backup-v1",
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		Version:    Version,
		BuildDate:  BuildDate,
		GitCommit:  GitCommit,
		Database:   h.backupDBInfo(),
		RestoreDoc: "BACKUP_RESTORE.md",
	}
	if host, err := os.Hostname(); err == nil {
		manifest.Hostname = host
	}

	manifestPath := filepath.Join(tmp, "manifest.json")
	parts := []string{manifestPath}
	addFile := func(name, path, detail string) error {
		size, sum, err := fileStatSHA256(path)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		manifest.Components = append(manifest.Components, backupComponent{
			Name: name, Path: filepath.Base(path), Size: size, SHA256: sum, Status: "ok", Detail: detail,
		})
		parts = append(parts, path)
		return nil
	}

	sqlPath := filepath.Join(tmp, "postgres-stepui.sql")
	if err := h.writePGDump(ctx, sqlPath); err != nil {
		return "", "", err
	}
	if err := addFile("postgres", sqlPath, "pg_dump plain SQL"); err != nil {
		return "", "", err
	}
	for _, item := range h.backupDirs() {
		target := filepath.Join(tmp, item.name+".tgz")
		if err := writeDirTGZ(item.source, target); err != nil {
			return "", "", fmt.Errorf("%s: %w", item.name, err)
		}
		if err := addFile(item.name, target, item.source); err != nil {
			return "", "", err
		}
	}

	if err := writeManifest(manifestPath, manifest); err != nil {
		return "", "", err
	}
	bundleName = fmt.Sprintf("step-ca-ui-backup-%s.tgz", ts)
	bundlePath = filepath.Join(tmp, bundleName)
	if err := writeBundleTGZ(bundlePath, parts); err != nil {
		return "", "", err
	}
	return bundlePath, bundleName, nil
}

type backupDir struct{ name, source string }

func (h *Handler) backupDirs() []backupDir {
	return []backupDir{
		{"step-ca-data", "/home/step"},
		{"step-ui-data", "/opt/step-ui/data"},
		{"step-ui-certs", h.cfg.CertsDir},
		{"step-ui-uploads", h.cfg.UploadDir},
		{"step-ui-le-certs", le.LEDirectory},
	}
}
func (h *Handler) writePGDump(ctx context.Context, path string) error {
	info, err := parsePostgresURL(h.cfg.DatabaseURL)
	if err != nil {
		return err
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	args := []string{"-h", info.host, "-p", info.port, "-U", info.user, "-d", info.db, "--no-owner", "--no-privileges"}
	cmd := exec.CommandContext(timeoutCtx, "pg_dump", args...)
	cmd.Env = append(os.Environ(), "PGPASSWORD="+info.password)
	out, err := os.Create(path)
	if err != nil {
		return err
	}
	cmd.Stdout = out
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err = cmd.Run()
	if cerr := out.Close(); err == nil && cerr != nil {
		return cerr
	}
	if err != nil {
		return fmt.Errorf("pg_dump: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (h *Handler) backupDBInfo() map[string]string {
	info, err := parsePostgresURL(h.cfg.DatabaseURL)
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	return map[string]string{"host": info.host, "port": info.port, "database": info.db, "user": info.user}
}

type postgresInfo struct {
	host     string
	port     string
	user     string
	password string
	db       string
}

func parsePostgresURL(raw string) (postgresInfo, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return postgresInfo{}, err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return postgresInfo{}, fmt.Errorf("unsupported database URL scheme: %s", u.Scheme)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Hostname()
		port = u.Port()
	}
	if port == "" {
		port = "5432"
	}
	user := u.User.Username()
	password, _ := u.User.Password()
	db := strings.TrimPrefix(u.Path, "/")
	if host == "" || user == "" || db == "" {
		return postgresInfo{}, fmt.Errorf("database URL must include host, user and database")
	}
	return postgresInfo{host: host, port: port, user: user, password: password, db: db}, nil
}

func writeManifest(path string, manifest backupManifest) error {
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0600)
}
func fileStatSHA256(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return size, hex.EncodeToString(h.Sum(nil)), nil
}

// writeTGZ создаёт архив. Ошибки закрытия не теряются: именно там всплывает
// нехватка места на диске.
func writeTGZ(target string, fill func(*tar.Writer) error) error {
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	gw := gzip.NewWriter(out)
	tw := tar.NewWriter(gw)
	err = fill(tw)
	for _, c := range []io.Closer{tw, gw, out} {
		if cerr := c.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// addTarFile кладёт в архив обычный файл. Размер берётся у открытого файла и
// копируется ровно столько же: во время бэкапа CA может дописывать свою базу.
func addTarFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	hdr.Name = name
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, info.Size()); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

func writeDirTGZ(source, target string) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", source)
	}
	return writeTGZ(target, func(tw *tar.Writer) error {
		return filepath.WalkDir(source, func(path string, d os.DirEntry, err error) error {
			if err == nil && path != source {
				err = addTarEntry(tw, source, path, d)
			}
			// Файл мог исчезнуть, пока шёл обход: CA сама чистит свою базу.
			if err != nil && path != source && os.IsNotExist(err) {
				return nil
			}
			return err
		})
	})
}

func addTarEntry(tw *tar.Writer, source, path string, d os.DirEntry) error {
	rel, err := filepath.Rel(source, path)
	if err != nil {
		return err
	}
	name := filepath.ToSlash(rel)
	if d.Type().IsRegular() {
		return addTarFile(tw, path, name)
	}
	link := ""
	switch {
	case d.IsDir():
		name += "/"
	case d.Type()&os.ModeSymlink != 0:
		if link, err = os.Readlink(path); err != nil {
			return err
		}
	default:
		return nil // сокеты и каналы восстанавливать незачем
	}
	info, err := d.Info()
	if err != nil {
		return err
	}
	hdr, err := tar.FileInfoHeader(info, link)
	if err != nil {
		return err
	}
	hdr.Name = name
	return tw.WriteHeader(hdr)
}

func writeBundleTGZ(target string, files []string) error {
	return writeTGZ(target, func(tw *tar.Writer) error {
		for _, path := range files {
			if err := addTarFile(tw, path, filepath.Base(path)); err != nil {
				return err
			}
		}
		return nil
	})
}
