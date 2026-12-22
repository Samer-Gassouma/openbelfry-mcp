/** Types for the lightweight JSON context index in data/index.json. */

export interface ArchitectureComponent {
  name: string;
  service: string;
  host?: string;
  port?: string;
  description: string;
  source: string;
}

export interface SubdomainInfo {
  host: string;
  targets: string[];
  purpose: string;
  source: string;
}

export interface AuthSpec {
  sign_in: Record<string, unknown>;
  sessions: Record<string, unknown>;
  nip46: Record<string, unknown>;
  nip98: Record<string, unknown>;
  identity: Record<string, unknown>;
}

export interface ArchitectureInfo {
  summary: string;
  stack: string[];
  components: ArchitectureComponent[];
  subdomains: SubdomainInfo[];
  auth: AuthSpec;
  encryption: Record<string, unknown>;
  key_rules: string[];
  sources: string[];
}

export interface RepoMapEntry {
  path: string;
  kind: "dir" | "file" | "doc" | "config" | "service";
  purpose: string;
}

export interface RepoMap {
  root: string;
  description: string;
  entries: RepoMapEntry[];
}

export interface EndpointInfo {
  method: string;
  path: string;
  host: string;
  service: string;
  auth: string;
  purpose: string;
  source: string;
}

export interface DocChunk {
  id: string;
  path: string;
  title: string;
  heading: string;
  text: string;
}

export interface Recipe {
  task: string;
  title: string;
  summary: string;
  files: string[];
  steps: string[];
  test_commands: string[];
}

export interface IndexData {
  version: 1;
  source_root: string;
  architecture: ArchitectureInfo;
  repos: Record<string, RepoMap>;
  endpoints: EndpointInfo[];
  docs: DocChunk[];
  recipes: Recipe[];
}
