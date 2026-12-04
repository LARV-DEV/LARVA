import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "LARVA",
  version: packageJson.version,
  copyright: `© ${currentYear}, LARVA.`,
  meta: {
    title: "LARVA — Autonomous Penetration Testing Console",
    description: "Console for the LLM-driven autonomous penetration testing system",
  },
};
