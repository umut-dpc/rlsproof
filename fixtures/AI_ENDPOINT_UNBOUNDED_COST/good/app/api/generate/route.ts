import OpenAI from "openai";
import { createServerClient } from "@supabase/ssr";

const ALLOWED_MODELS = ["gpt-4o-mini", "gpt-4.1-mini"];
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

export async function POST(req: Request) {
  const supabase = createServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { data: reserved } = await supabase.rpc("reserve_ai_budget", { p_tokens: 1000 });
  if (!reserved?.ok) return new Response("Budget exceeded", { status: 429 });

  const { prompt, model } = await req.json();
  if (!ALLOWED_MODELS.includes(model)) {
    return new Response("Unsupported model", { status: 400 });
  }

  const completion = await openai.chat.completions.create({
    model,
    max_tokens: 600,
    messages: [{ role: "user", content: String(prompt).slice(0, 4000) }],
  });
  return Response.json(completion.choices[0].message);
}
