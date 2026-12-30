package le

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"step-ui/models"
)

// fakeDB отдаёт настройки, запоминает изменения и отказывает на одном из них.
type fakeDB struct {
	failOn string
	execs  []string
}

func (f *fakeDB) Connect(context.Context) (driver.Conn, error) { return f, nil }
func (f *fakeDB) Driver() driver.Driver                        { return nil }
func (f *fakeDB) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not supported") }
func (f *fakeDB) Close() error                                 { return nil }
func (f *fakeDB) Begin() (driver.Tx, error)                    { return nil, errors.New("not supported") }

func (f *fakeDB) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if f.failOn != "" && strings.Contains(q, f.failOn) {
		return nil, errors.New("connection refused")
	}
	for _, a := range args {
		if s, ok := a.Value.(string); ok {
			q += " |" + s
		}
	}
	f.execs = append(f.execs, q)
	return driver.RowsAffected(1), nil
}

func (f *fakeDB) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	return &settingsRow{}, nil
}

type settingsRow struct{ done bool }

func (*settingsRow) Columns() []string { return make([]string, 9) }
func (*settingsRow) Close() error      { return nil }
func (r *settingsRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, []driver.Value{int64(1), "a@b.c", "http01", "", "", "", "", "", time.Now()})
	return nil
}

func TestProcessSavesTheResult(t *testing.T) {
	real := issueCert
	t.Cleanup(func() { issueCert = real })
	now := time.Now()
	issueCert = func(LEConfig) (*LEResult, error) {
		return &LEResult{CertPath: "/x.crt", KeyPath: "/x.key", IssuedAt: &now, ExpiresAt: &now}, nil
	}
	run := func(f *fakeDB) (string, error) {
		db := sql.OpenDB(f)
		defer db.Close()
		err := Process(db, &models.LECertificate{ID: 1, Domain: "example.com"}, "renew")
		return strings.Join(f.execs, "\n"), err
	}

	if done, err := run(&fakeDB{}); err != nil || !strings.Contains(done, "status='active'") || strings.Contains(done, "|error") {
		t.Fatalf("err=%v, queries:\n%s", err, done)
	}
	// База отказала на записи итога: сертификат не должен остаться в «выпускается».
	done, err := run(&fakeDB{failOn: "cert_path"})
	if err == nil {
		t.Fatal("unsaved certificate is reported as a success")
	}
	if !strings.Contains(done, "SET status=$1,last_error=$2") || !strings.Contains(done, "|error |"+err.Error()) {
		t.Fatalf("certificate stays pending, queries:\n%s", done)
	}
}
