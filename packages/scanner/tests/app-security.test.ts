import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { scanPath } from "../src";

jest.setTimeout(60_000);

function project(files: Record<string, string[]>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hub-app-"));
  for (const [name, lines] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), lines.join("\n") + "\n");
  }
  return dir;
}

const found = (dir: string, rules: string[]): string[] =>
  scanPath(dir, { config: false })
    .results.flatMap((r) => r.findings.filter((f) => rules.includes(f.ruleId)).map((f) => `${path.basename(r.file)}:${f.location.startLine}:${f.ruleId}`))
    .sort();

describe("app wiring checks", () => {
  it("public Supabase buckets that hold private files, in SQL and in code", () => {
    const dir = project({
      "supabase/migrations/001.sql": [
        "insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);",
        "insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true), ('exports', 'exports', false);",
      ],
      "scripts/setup.ts": [
        "await supabase.storage.createBucket('documents', { public: true });",
        "await supabase.storage.createBucket('images', { public: true });",
        "await supabase.storage.createBucket('private-files', { public: false });",
      ],
    });
    expect(found(dir, ["supabase-rls"])).toEqual(["001.sql:2:supabase-rls", "setup.ts:1:supabase-rls"]);
  });

  it("OAuth without state: passport strategies and hand-built authorize URLs", () => {
    const dir = project({
      "auth.js": [
        "const GitHubStrategy = require('passport-github2').Strategy;",
        "passport.use(new GitHubStrategy({ clientID: ID, clientSecret: S, callbackURL: '/cb' }, verify));", // 2
        "passport.use(new GitHubStrategy({ clientID: ID, clientSecret: S, callbackURL: '/cb', state: true }, verify));",
      ],
      "login.ts": [
        "export function loginUrl() {",
        "  return `https://github.com/login/oauth/authorize?client_id=${CLIENT_ID}&redirect_uri=${REDIRECT}`;", // 2
        "}",
      ],
      "safe-login.ts": [
        "export function loginUrl(state: string) {",
        "  return `https://github.com/login/oauth/authorize?client_id=${CLIENT_ID}&state=${state}`;",
        "}",
      ],
    });
    expect(found(dir, ["csrf"])).toEqual(["auth.js:2:csrf", "login.ts:2:csrf"]);
  });

  it("the Next.js image optimizer open to every host", () => {
    const dir = project({
      "next.config.js": ["module.exports = { images: { remotePatterns: [{ protocol: 'https', hostname: '**' }, { hostname: 'cdn.example.com' }] } };"],
    });
    expect(found(dir, ["ssrf"])).toEqual(["next.config.js:1:ssrf"]);
  });

  it("GraphQL mutations that never look at the caller, and Apollo CSRF prevention off", () => {
    const dir = project({
      "resolvers.js": [
        "export const resolvers = {",
        "  Mutation: {",
        "    deletePost: (_, { id }, ctx) => ctx.prisma.post.delete({ where: { id } }),", // 3
        "    updatePost: (_, { id, title }, { user, prisma }) => { if (!user) throw new Error('no'); return prisma.post.update({ where: { id, authorId: user.id }, data: { title } }); },",
        "    signup: (_, args, ctx) => ctx.prisma.user.create({ data: args }),",
        "    async publish(_, { id }, context) { requireAuth(context); return db.publish(id); },",
        "    createDraft: withAuth((_, args, ctx) => ctx.prisma.post.create({ data: args })),",
        "  },",
        "};",
        "const server = new ApolloServer({ typeDefs, resolvers, csrfPrevention: false });", // 10
      ],
    });
    expect(found(dir, ["broken-access-control", "csrf"])).toEqual(["resolvers.js:10:csrf", "resolvers.js:3:broken-access-control"]);
  });
});
