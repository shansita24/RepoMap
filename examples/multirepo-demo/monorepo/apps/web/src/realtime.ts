import { createClient } from '@supabase/supabase-js';

const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);

export function watchCommissions(onChange: (row: unknown) => void) {
  return supabase.channel('commissions').on('postgres_changes', { event: '*', schema: 'public', table: 'commissions' }, onChange).subscribe();
}

export const socket = new WebSocket('wss://realtime.example.com/ws');
