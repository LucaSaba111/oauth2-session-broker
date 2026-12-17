// Entry point: `npm start` (Node >= 22.18 runs TypeScript directly).
import { Broker } from "./broker.ts";
import { createApp } from "./app.ts";
import { ConfigError, loadConfig } from "./config.ts";
import { jsonLogger } from "./log.ts";
import { DiscordProvider } from "./providers/discord.ts";
import { SessionIssuer } from "./session.ts";

const logger = jsonLogger();
let config;
try {
  config = loadConfig(process.env);
} catch (err) {
  if (err instanceof ConfigError) {
    logger.warn("config_error", { reason: err.message });
    process.exit(1);
  }
  throw err;
}

const sessions = new SessionIssuer({ ...config.session, acceptDevSessions: config.devLogin });
const provider = new DiscordProvider(config.discord);
const broker = new Broker({
  provider,
  sessions,
  logger,
  devLogin: config.devLogin,
  allowChannelContexts: config.allowChannelContexts,
});
const app = createApp({ broker, sessions, logger, devLogin: config.devLogin, trustProxy: config.trustProxy });

app.listen(config.port, () => {
  logger.info("listening", { port: config.port, devLogin: config.devLogin });
});
