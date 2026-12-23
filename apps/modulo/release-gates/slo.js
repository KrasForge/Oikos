// Release gate and baseline for Modulo: the note calls of k6-tests/tests/crud-operations.js in the
// Modulo repository, with the limits of the platform plan. It fails as well when it measured
// nothing. About 10 requests a second stay below Modulo's own rate limit (900 a minute).
import http from 'k6/http';
import { check } from 'k6';

const base = __ENV.BASE_URL;
const read = { operation: 'read' };
const write = { operation: 'write' };

export const options = {
  scenarios: {
    notes: {
      executor: 'constant-arrival-rate',
      rate: 2,
      duration: __ENV.DURATION || '2m',
      preAllocatedVUs: 10,
      maxVUs: 30,
    },
  },
  thresholds: {
    'http_req_duration{operation:read}': ['p(95)<180'],
    'http_req_duration{operation:write}': ['p(95)<450'],
    'http_req_failed{scenario:notes}': ['rate<0.01'],
    'http_reqs{operation:read}': ['count>=100'],
    'http_reqs{operation:write}': ['count>=100'],
    checks: ['rate>0.99'],
  },
  summaryTrendStats: ['med', 'p(95)', 'p(99)', 'max'],
};

// The client modulo-load-test counts as an editor and owns only the notes it creates here.
export function setup() {
  const answer = http.post(__ENV.TOKEN_URL, {
    grant_type: 'client_credentials',
    client_id: __ENV.CLIENT_ID,
    client_secret: __ENV.CLIENT_SECRET,
    audience: 'modulo-api',
  });
  if (answer.status !== 200) throw new Error(`no token: ${answer.status}`);
  return { token: answer.json('access_token') };
}

export default function ({ token }) {
  const params = (tags) => ({ tags, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' } });
  const note = (content) => JSON.stringify({ title: `Release gate ${__VU}-${__ITER}`, content, markdownContent: content, tagNames: ['release-gate'] });

  check(http.get(`${base}/api/me`, params(read)), { 'me: 200': (r) => r.status === 200 });

  const created = http.post(`${base}/api/notes`, note('created'), params(write));
  if (!check(created, { 'create: 201': (r) => r.status === 201 })) return;
  const url = `${base}/api/notes/${created.json('id')}`;
  const tagged = (tags) => ({ ...params(tags), tags: { ...tags, name: '/api/notes/{id}' } });

  check(http.get(url, tagged(read)), { 'read: 200': (r) => r.status === 200 });
  check(http.put(url, note('updated'), tagged(write)), { 'update: 200': (r) => r.status === 200 });
  check(http.del(url, null, tagged(write)), { 'delete: 204': (r) => r.status === 204 });
}
