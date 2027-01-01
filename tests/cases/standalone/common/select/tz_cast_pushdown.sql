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

-- Casting to a zoned type reads the zone-less values as wall-clock times in that zone, so
-- both rows fall on 2024-01-01 in Asia/Shanghai but on two different days in UTC.
SELECT
    host,
    date_trunc('day', arrow_cast(ts, 'Timestamp(Millisecond, Some("Asia/Shanghai"))')) AS d,
    count(*) AS c
FROM tz_cast_pushdown
GROUP BY host, d
ORDER BY host, d;

SELECT
    host,
    date_trunc('day', ts::TIMESTAMP(3) AT TIME ZONE 'Asia/Shanghai') AS d,
    sum(v) AS s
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
