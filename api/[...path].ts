import type { Request, Response } from 'express';
import { createApp } from '../server';

let appPromise: ReturnType<typeof createApp> | undefined;

export default async function handler(
  req: Request,
  res: Response
): Promise<void> {
  if (!appPromise) {
    appPromise = createApp();
  }

  const app = await appPromise;
  app(req, res);
}
