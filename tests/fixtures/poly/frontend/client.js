const http = require("http");

export class ApiClient {
  get(path) {
    return fetch(path).then((r) => r.json());
  }
}

export function helper(a, b) {
  return a + b;
}
