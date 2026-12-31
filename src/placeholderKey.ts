/** What people write where a key belongs. */
const PLACEHOLDER_WORDS =
  /my|your|our|the|some|a|an|this|is|not|real|invalid|openrouter|openai|groq|perplexity|grok|xai|github|anthropic|claude|gpt|api|key|token|secret|goes|here|example|sample|placeholder|dummy|fake|mock|test(?:ing)?|demo|canary|change|replace|insert|paste|enter|with|for|only|me|value|config|dotenv|local|dev/gi;
const SAYS_SO = /my[-_]?(?:api|openai|secret)|your|example|sample|placeholder|dummy|fake|mock|canary|not[-_]?(?:a[-_]?)?real|invalid|change[-_]?me|replace|insert|goes[-_]?here|test[-_]?(?:api[-_]?)?key/i;
/** Counting, the alphabet and one character held down: `1234567890`, `abcdef`, `xxxx`. */
const FILLER = /(.)\1{3,}|(?:0?123456789?0?|abcdef(?:g(?:h(?:i(?:j(?:k(?:l(?:m(?:n(?:o(?:p)?)?)?)?)?)?)?)?)?)?)+/gi;
/** A key has at least this much that no word accounts for. */
const MIN_RANDOM = 12;

/**
 * Whether something shaped like a key only stands in for one. It has to say so
 * in words, and what is left without words and filler has to be too short to
 * be a key, so a real key next to the word "test" is still a key.
 */
export function isPlaceholderKey(key: string): boolean {
  const body = key.replace(/^(?:sk-(?:ant-|proj-|or-v1-)?|gsk_|pplx-|xai-|ghp_|github_pat_)/, "");
  if (!SAYS_SO.test(body) && !/^(.)\1*$/.test(body.replace(/[-_]/g, ""))) return false;
  return body.replace(FILLER, "").replace(PLACEHOLDER_WORDS, "").replace(/[-_]/g, "").length < MIN_RANDOM;
}
