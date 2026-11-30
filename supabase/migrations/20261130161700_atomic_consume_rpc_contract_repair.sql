-- Staging contract repair for the atomic receipt-consume RPC.
-- SECURITY INVOKER: relies on service_role table privileges; function execute
-- is limited to service_role. Never apply to production without review.
create or replace function public.vgs_consume_validation_receipt(
    p_revalidation_id text,
    p_proposal_id text
) returns jsonb
language plpgsql
security invoker
set search_path = pg_catalog, public
as $$
declare
    consumed_row public.vgs_validation_receipts%rowtype;
begin
    update public.vgs_validation_receipts
       set consumed_at = clock_timestamp()
     where revalidation_id = p_revalidation_id
       and proposal_id = p_proposal_id
       and consumed_at is null
    returning * into consumed_row;

    if not found then
        return null;
    end if;
    return to_jsonb(consumed_row);
end;
$$;
revoke all on function public.vgs_consume_validation_receipt(text, text) from public, anon, authenticated;
grant execute on function public.vgs_consume_validation_receipt(text, text) to service_role;
