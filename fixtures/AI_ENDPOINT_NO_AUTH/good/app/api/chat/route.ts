import OpenAI from "openai";
import { createServerClient } from "@supabase/ssr";
import { Ratelimit } from "@upstash/ratelimit";

const ALLOWED_MODELS = new Set(["gpt-4o-mini"]);
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const ratelimit = new Ratelimit({});

export async function POST(req: Request) {
  const supabase = createServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });

  const { success } = await ratelimit.limit(user.id);
  if (!success) return new Response("Too Many Requests", { status: 429 });

  const { prompt, model } = await req.json();
  const chosenModel = ALLOWED_MODELS.has(model) ? model : "gpt-4o-mini";

  const completion = await openai.chat.completions.create({
    model: chosenModel,
    max_tokens: 512,
    messages: [{ role: "user", content: String(prompt).slice(0, 2000) }],
  });
  return Response.json(completion.choices[0].message);
}
