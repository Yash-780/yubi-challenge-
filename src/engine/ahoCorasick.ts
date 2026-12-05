import { FindingCategory, InvariantId, ViolationSeverity } from './types.js';

export interface PolicyPattern {
  id: string;
  phrase: string;
  category: FindingCategory;
  invariantId: InvariantId;
  severity: ViolationSeverity;
  detail: string;
}

export interface AutomatonMatch {
  pattern: PolicyPattern;
  start: number;
  end: number;
}

interface TrieNode {
  children: Map<string, number>;
  fail: number;
  outputs: PolicyPattern[];
}

/**
 * Compiled Aho-Corasick multi-pattern finite automaton.
 * Scans canonicalized text in deterministic O(n + z) time independent of pattern dictionary size.
 */
export class AhoCorasickAutomaton {
  private nodes: TrieNode[] = [];

  constructor(patterns: PolicyPattern[]) {
    this.build(patterns);
  }

  private build(patterns: PolicyPattern[]): void {
    this.nodes = [{ children: new Map(), fail: 0, outputs: [] }];

    for (const pattern of patterns) {
      const normalized = pattern.phrase.trim().toLowerCase();
      if (!normalized) continue;
      let state = 0;
      for (const ch of normalized) {
        let next = this.nodes[state].children.get(ch);
        if (next === undefined) {
          next = this.nodes.length;
          this.nodes.push({ children: new Map(), fail: 0, outputs: [] });
          this.nodes[state].children.set(ch, next);
        }
        state = next;
      }
      this.nodes[state].outputs.push({ ...pattern, phrase: normalized });
    }

    // BFS to construct failure links and propagate dictionary output links
    const queue: number[] = [];
    for (const childState of this.nodes[0].children.values()) {
      this.nodes[childState].fail = 0;
      queue.push(childState);
    }

    let head = 0;
    while (head < queue.length) {
      const current = queue[head++];
      for (const [ch, next] of this.nodes[current].children.entries()) {
        queue.push(next);
        let f = this.nodes[current].fail;
        while (f !== 0 && !this.nodes[f].children.has(ch)) {
          f = this.nodes[f].fail;
        }
        const failTarget = this.nodes[f].children.get(ch) ?? 0;
        this.nodes[next].fail = failTarget;
        if (this.nodes[failTarget].outputs.length > 0) {
          this.nodes[next].outputs = [
            ...this.nodes[next].outputs,
            ...this.nodes[failTarget].outputs,
          ];
        }
      }
    }
  }

  public scan(text: string): AutomatonMatch[] {
    const matches: AutomatonMatch[] = [];
    let state = 0;

    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      while (state !== 0 && !this.nodes[state].children.has(ch)) {
        state = this.nodes[state].fail;
      }
      state = this.nodes[state].children.get(ch) ?? 0;

      const outputs = this.nodes[state].outputs;
      if (outputs.length > 0) {
        for (const pattern of outputs) {
          const start = i - pattern.phrase.length + 1;
          const end = i + 1;
          if (this.isWordBounded(text, start, end)) {
            matches.push({ pattern, start, end });
          }
        }
      }
    }

    return matches;
  }

  private isWordBounded(text: string, start: number, end: number): boolean {
    const leftOk = start === 0 || !/[a-z0-9]/.test(text[start - 1]);
    const rightOk = end === text.length || !/[a-z0-9]/.test(text[end]);
    return leftOk && rightOk;
  }
}
