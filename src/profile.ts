import {getPinning} from './cloudflare-ips.js';

/**
 * The ranges the page may pick addresses from: those that answered for this
 * domain when the build tried them, and the prefix that turns an IPv4 address
 * of them into an IPv6 one.
 */
export function rangesResponse(): Response {
  const {pinnable, v6prefix} = getPinning();
  return new Response(JSON.stringify({v4: pinnable, v6prefix}), {
    headers: {
      'content-type': 'application/json',
      'cache-control': 'public, max-age=3600',
    },
  });
}
