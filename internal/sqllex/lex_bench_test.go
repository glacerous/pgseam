package sqllex

import "testing"

func BenchmarkSplitStatements(b *testing.B) {
	sql := `BEGIN; SET LOCAL search_path = app; SELECT id, name FROM "users" WHERE email = 'a@b.com' AND active = true; SELECT set_config('app.tenant', 't1', true); COMMIT;`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = SplitStatements(sql)
	}
}

func BenchmarkRedactLiterals(b *testing.B) {
	sql := `SELECT set_config('app.secret', E'tok\'en', false), $$body$$ WHERE id = $1`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RedactLiterals(sql)
	}
}
