WITH tables AS (
    SELECT c.oid, c.relname
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
), definitions AS (
    SELECT jsonb_build_array(t.relname, 'column', a.attname,
               format_type(a.atttypid, a.atttypmod), a.attnotnull,
               a.attidentity, a.attgenerated, pg_get_expr(d.adbin, d.adrelid)) AS item
    FROM tables t JOIN pg_attribute a ON a.attrelid = t.oid
    LEFT JOIN pg_attrdef d ON d.adrelid = t.oid AND d.adnum = a.attnum
    WHERE a.attnum > 0 AND NOT a.attisdropped
    UNION ALL
    SELECT jsonb_build_array(t.relname, 'constraint', c.conname,
               pg_get_constraintdef(c.oid), c.convalidated)
    FROM tables t JOIN pg_constraint c ON c.conrelid = t.oid
    UNION ALL
    SELECT jsonb_build_array(t.relname, 'index', pg_get_indexdef(i.indexrelid),
               i.indisvalid)
    FROM tables t JOIN pg_index i ON i.indrelid = t.oid
)
SELECT item::text FROM definitions ORDER BY item::text COLLATE "C";
