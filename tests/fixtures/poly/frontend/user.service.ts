import express from "express";
import { ApiClient } from "./client";

export interface User {
  id: string;
  name: string;
}

export type UserId = string;

export class UserService {
  constructor(private client: ApiClient) {}

  async getUser(id: UserId): Promise<User> {
    return this.client.get(`/users/${id}`);
  }
}

export function makeRouter() {
  const app = express();
  app.get("/users/:id", (req, res) => res.json(req.params.id));
  app.post("/login", login);
  return app;
}

function login(req, res) {
  return res.sendStatus(200);
}
