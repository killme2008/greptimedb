-- The older release saved the zone as UTC, and the view still reads it as UTC.
SELECT host, d, c FROM zoned_days_old ORDER BY host, d;

CREATE VIEW zoned_days_new AS
SELECT
    host,
    date_trunc('day', (ts AT TIME ZONE 'UTC') AT TIME ZONE 'Asia/Shanghai') AS d,
    count(*) AS c
FROM zoned_view_metrics
GROUP BY host, d;

SELECT host, d, c FROM zoned_days_new ORDER BY host, d;
