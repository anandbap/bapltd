-- Fake data for the performance test. The only role that can read it is perf_reader, which PostgREST
-- takes on for requests carrying the token that only the gateway holds.
create role perf_reader nologin;

create table orders (
  id       int primary key,
  customer text    not null,
  total    numeric not null
);
insert into orders
  select i, 'customer-' || i, (i % 500) + 0.99 from generate_series(1, 10000) as i;

create function get_order() returns json
  language sql stable
  as $$ select row_to_json(o) from orders o where o.id = 1 + floor(random() * 10000)::int $$;

revoke execute on function get_order() from public;
grant usage on schema public to perf_reader;
grant select on orders to perf_reader;
grant execute on function get_order() to perf_reader;
