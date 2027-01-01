CREATE TABLE zoned_view_metrics (
    host STRING PRIMARY KEY,
    ts TIMESTAMP(3) TIME INDEX,
    v DOUBLE,
);

-- 01:00Z and 23:00Z are one day in UTC and two days in Asia/Shanghai.
INSERT INTO zoned_view_metrics VALUES
    ('a', '2024-01-01 01:00:00', 1),
    ('a', '2024-01-01 23:00:00', 2);

CREATE VIEW zoned_days_old AS
SELECT
    host,
    date_trunc('day', (ts AT TIME ZONE 'UTC') AT TIME ZONE 'Asia/Shanghai') AS d,
    count(*) AS c
FROM zoned_view_metrics
GROUP BY host, d;
