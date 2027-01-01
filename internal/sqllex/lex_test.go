package sqllex

import "testing"

func TestSplitStatements_StringsCommentsDollarQuotes(t *testing.T) {
	tests := []struct {
		name      string
		sql       string
		wantCount int
		wantFirst string
	}{
		{
			name:      "multi statement",
			sql:       "BEGIN; SET LOCAL search_path = public; COMMIT;",
			wantCount: 3,
			wantFirst: "BEGIN",
		},
		{
			name:      "semicolon in string literal",
			sql:       "SELECT 'SET foo = 1; DROP TABLE x;'",
			wantCount: 1,
			wantFirst: "SELECT 'SET foo = 1; DROP TABLE x;'",
		},
		{
			name:      "escaped quotes in E string",
			sql:       `SELECT E'it\'s; SET a = 1'; SELECT 2`,
			wantCount: 2,
			wantFirst: `SELECT E'it\'s; SET a = 1'`,
		},
		{
			name:      "nested block comments ignored",
			sql:       "/* outer /* SET x = 1; */ still comment */ SELECT 1",
			wantCount: 1,
			wantFirst: "SELECT 1",
		},
		{
			name:      "line comment ignored",
			sql:       "-- SET search_path = bad;\nSELECT 1;",
			wantCount: 1,
			wantFirst: "SELECT 1",
		},
		{
			name:      "dollar quoted body ignored",
			sql:       "SELECT $$SET a = 1; PREPARE p AS SELECT 1;$$;",
			wantCount: 1,
			wantFirst: "SELECT $$SET a = 1; PREPARE p AS SELECT 1;$$",
		},
		{
			name:      "tagged dollar quote ignored",
			sql:       "SELECT $fn$SET role = 'x';$fn$; SELECT 2;",
			wantCount: 2,
			wantFirst: "SELECT $fn$SET role = 'x';$fn$",
		},
		{
			name:      "positional param not dollar quote",
			sql:       "SELECT set_config('app.tenant', $1, $2)",
			wantCount: 1,
			wantFirst: "SELECT set_config('app.tenant', $1, $2)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stmts := SplitStatements(tc.sql)
			if len(stmts) != tc.wantCount {
				t.Fatalf("got %d statements, want %d: %+v", len(stmts), tc.wantCount, stmts)
			}
			if stmts[0].SQL != tc.wantFirst {
				t.Fatalf("first SQL = %q, want %q", stmts[0].SQL, tc.wantFirst)
			}
		})
	}
}

func TestLex_ParamNotDollarQuote(t *testing.T) {
	toks := Lex("SELECT $1, $2, 'SET x = 1'")
	if len(toks) != 6 {
		t.Fatalf("got %d tokens, want 6: %+v", len(toks), toks)
	}
	if toks[1].Kind != TokParam || toks[1].Raw != "$1" {
		t.Fatalf("tok[1] = %+v, want TokParam($1)", toks[1])
	}
	if toks[3].Kind != TokParam || toks[3].Raw != "$2" {
		t.Fatalf("tok[3] = %+v, want TokParam($2)", toks[3])
	}
	if toks[5].Kind != TokString {
		t.Fatalf("tok[5] = %+v, want TokString", toks[5])
	}
}

func TestRedactLiterals(t *testing.T) {
	in := "SELECT set_config('app.secret', E'tok\\'en', false), $$body$$ WHERE id = $1"
	want := "SELECT set_config('?', '?', false), '?' WHERE id = $1"
	got := RedactLiterals(in)
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLex_TrailingBackslashNoPanic(t *testing.T) {
	toks := Lex(`E'abc\`)
	if len(toks) != 1 || toks[0].Kind != TokString || toks[0].Raw != `E'abc\` {
		t.Fatalf("unexpected tokens: %+v", toks)
	}
}

func TestLex_RangeDots(t *testing.T) {
	toks := Lex("SELECT 1..2, 3.14")
	// SELECT, 1, ., ., 2, ,, 3.14
	if len(toks) != 7 {
		t.Fatalf("got %d tokens, want 7: %+v", len(toks), toks)
	}
	if toks[1].Kind != TokNumber || toks[1].Raw != "1" {
		t.Fatalf("tok[1] = %+v, want 1", toks[1])
	}
	if toks[2].Kind != TokDot || toks[3].Kind != TokDot {
		t.Fatalf("expected two dots, got %+v %+v", toks[2], toks[3])
	}
	if toks[4].Kind != TokNumber || toks[4].Raw != "2" {
		t.Fatalf("tok[4] = %+v, want 2", toks[4])
	}
	if toks[6].Kind != TokNumber || toks[6].Raw != "3.14" {
		t.Fatalf("tok[6] = %+v, want 3.14", toks[6])
	}
}

func TestLex_QuotedIdentifiersNoLoop(t *testing.T) {
	toks := Lex(`COPY "copy_test" ("id", "name") FROM STDIN BINARY`)
	if len(toks) < 6 || toks[1].Kind != TokQuotedIdent || toks[1].Raw != `"copy_test"` {
		t.Fatalf("unexpected tokens: %+v", toks)
	}
}
