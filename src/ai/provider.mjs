import { AsyncLocalStorage } from 'node:async_hooks';
// Read environment settings after the companion loads its .env file.
const requests = new AsyncLocalStorage();
let preference;
function current() {
  return requests.getStore() || preference || {consent: process.env.GUARDIAN_SHARE_CODE === '1'};
}
export const withProvider = fn => requests.run(current(), fn);
export const modelLabel = () => 'OpenRouter · openrouter/free';
export function activeProviderKey(key = '') {
  const {sessionKey, consent} = current();
  return key || sessionKey || (!process.env.GUARDIAN_REMOTE && consent && process.env.OPENROUTER_API_KEY) || '';
}
export const enabled = () => Boolean(activeProviderKey());

export function setProviderPreference({provider='openrouter',model='openrouter/free',key,consent}) {
  if (provider !== 'openrouter' || model !== 'openrouter/free') throw Error('Unsupported provider or model');
  if (key !== undefined && (typeof key !== 'string' || key.length > 512 || /[\r\n]/.test(key))) throw Error('Invalid key');
  if (consent !== true) throw Error('Confirm external sharing');
  const sessionKey = key?.trim() || preference?.sessionKey;
  if (!sessionKey && (process.env.GUARDIAN_REMOTE || !process.env.OPENROUTER_API_KEY)) throw Error('Enter an OpenRouter API key first');
  preference = {sessionKey, consent:true};
  return {provider, label:modelLabel()};
}

export const audience = level => level === 'beginner'
  ? 'Explain for a beginner. Define technical terms and use a short example.'
  : 'Explain for an experienced engineer. Be concise about evidence, tradeoffs and verification.';

export async function completion(body,key,timeout=45000,signal) {
  const effectiveKey=activeProviderKey(key);
  if (!effectiveKey) throw Error('Connect an OpenRouter key first');
  const headers={'Content-Type':'application/json'};
  if (effectiveKey) headers.Authorization='Bearer '+effectiveKey;
  const response=await fetch('https://openrouter.ai/api/v1/chat/completions',{
    method:'POST',headers,redirect:'error',signal:signal ? AbortSignal.any([signal,AbortSignal.timeout(timeout)]) : AbortSignal.timeout(timeout),
    // Keep free reasoning models from spending the token budget on unemitted chain-of-thought.
    body:JSON.stringify({reasoning:{effort:'low',exclude:true},...body,model:'openrouter/free'})
  });
  if ([401,403].includes(response.status)) throw Error(modelLabel()+' authentication failed. Check your key.');
  if (response.status===429) throw Error(modelLabel()+' usage limit reached. Try another model or wait for the quota to reset.');
  return response;
}
