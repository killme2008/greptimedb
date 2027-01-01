-- Zoned timestamp expressions pushed down to datanodes must keep their zone.
CREATE TABLE tz_cast_pushdown (
    host STRING PRIMARY KEY,
    ts TIMESTAMP(3) TIME INDEX,
    v DOUBLE,
)
PARTITION ON COLUMNS (host) (
    host < 'm',
    host >= 'm'
);

INSERT INTO tz_cast_pushdown VALUES
    ('a', '2024-01-01 01:00:00', 1),
    ('a', '2024-01-01 23:00:00', 2),
    ('z', '2024-01-01 01:00:00', 3),
    ('z', '2024-01-01 23:00:00', 4);

-- 01:00Z and 23:00Z are one day in UTC but two days in Asia/Shanghai (09:00 on Jan 1,
-- 07:00 on Jan 2), so a lost zone changes both the groups and their labels.
SELECT
    host,
    date_trunc(
        'day',
        arrow_cast(
            arrow_cast(ts, 'Timestamp(Millisecond, Some("UTC"))'),
            'Timestamp(Millisecond, Some("Asia/Shanghai"))'
        )
    ) AS d,
    count(*) AS c
FROM tz_cast_pushdown
GROUP BY host, d
ORDER BY host, d;

SELECT
    host,
    arrow_typeof(arrow_cast(ts, 'Timestamp(Millisecond, Some("Asia/Shanghai"))')) AS t
FROM tz_cast_pushdown
WHERE host = 'a'
ORDER BY ts
LIMIT 1;

DROP TABLE tz_cast_pushdown;
