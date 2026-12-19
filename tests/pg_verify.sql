SELECT count(*), sum(length(payload)), md5(string_agg(md5(payload), '' ORDER BY id)) FROM t;
