import { createClient } from '@supabase/supabase-js';
import { ApolloClient, InMemoryCache } from '@apollo/client';

const supabase = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);

export function watchCommissions(onChange: (row: unknown) => void) {
  return supabase.channel('commissions').on('postgres_changes', { event: '*', schema: 'public', table: 'commissions' }, onChange).subscribe();
}

// live summaries from the AI service
export const socket = new WebSocket(`${process.env.AI_WS_URL}/ai/v1/stream`);

// the UI's GraphQL endpoint lives in the api service
export const graph = new ApolloClient({ uri: `${process.env.API_BASE_URL}/graphql`, cache: new InMemoryCache() });
