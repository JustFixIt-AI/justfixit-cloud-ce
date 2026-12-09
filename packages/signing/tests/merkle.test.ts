import { describe, it, expect } from "vitest";
import {
  buildMerkleTree,
  computeMerkleRoot,
  verifyMerkleProof,
} from "../src/merkle.js";
import { generateMerkleProof } from "../src/merkle.js";

describe("Merkle Tree", () => {
  describe("buildMerkleTree", () => {
    it("builds a tree from a single chunk", () => {
      const tree = buildMerkleTree(["hello"]);
      expect(tree.root).toBeDefined();
      expect(tree.leaves).toHaveLength(1);
      expect(tree.layers).toHaveLength(1);
    });

    it("builds a tree from two chunks", () => {
      const tree = buildMerkleTree(["hello", "world"]);
      expect(tree.root).toBeDefined();
      expect(tree.leaves).toHaveLength(2);
      expect(tree.layers).toHaveLength(2);
    });

    it("builds a tree from odd number of chunks", () => {
      const tree = buildMerkleTree(["a", "b", "c"]);
      expect(tree.root).toBeDefined();
      expect(tree.leaves).toHaveLength(3);
      // 3 leaves -> 2 nodes -> 1 root = 3 layers
      expect(tree.layers).toHaveLength(3);
    });

    it("builds a tree from empty input", () => {
      const tree = buildMerkleTree([]);
      expect(tree.root).toBeDefined();
    });

    it("produces different roots for different content", () => {
      const tree1 = buildMerkleTree(["hello", "world"]);
      const tree2 = buildMerkleTree(["hello", "mars"]);
      expect(tree1.root).not.toBe(tree2.root);
    });

    it("produces consistent roots for same content", () => {
      const tree1 = buildMerkleTree(["hello", "world"]);
      const tree2 = buildMerkleTree(["hello", "world"]);
      expect(tree1.root).toBe(tree2.root);
    });
  });

  describe("computeMerkleRoot", () => {
    it("matches buildMerkleTree root", () => {
      const chunks = ["foo", "bar", "baz"];
      const root = computeMerkleRoot(chunks);
      const tree = buildMerkleTree(chunks);
      expect(root).toBe(tree.root);
    });
  });

  describe("Merkle proofs", () => {
    it("generates and verifies a proof for first leaf", () => {
      const tree = buildMerkleTree(["a", "b", "c", "d"]);
      const proof = generateMerkleProof(tree, 0);
      expect(verifyMerkleProof(proof)).toBe(true);
    });

    it("generates and verifies a proof for last leaf", () => {
      const tree = buildMerkleTree(["a", "b", "c", "d"]);
      const proof = generateMerkleProof(tree, 3);
      expect(verifyMerkleProof(proof)).toBe(true);
    });

    it("generates and verifies a proof for middle leaf", () => {
      const tree = buildMerkleTree(["a", "b", "c", "d", "e"]);
      const proof = generateMerkleProof(tree, 2);
      expect(verifyMerkleProof(proof)).toBe(true);
    });

    it("rejects a proof with tampered root", () => {
      const tree = buildMerkleTree(["a", "b", "c", "d"]);
      const proof = generateMerkleProof(tree, 0);
      proof.root = "0000000000000000000000000000000000000000000000000000000000000000";
      expect(verifyMerkleProof(proof)).toBe(false);
    });

    it("rejects a proof with tampered leaf", () => {
      const tree = buildMerkleTree(["a", "b", "c", "d"]);
      const proof = generateMerkleProof(tree, 0);
      proof.leaf = "0000000000000000000000000000000000000000000000000000000000000000";
      expect(verifyMerkleProof(proof)).toBe(false);
    });

    it("throws for out of bounds leaf index", () => {
      const tree = buildMerkleTree(["a", "b"]);
      expect(() => generateMerkleProof(tree, 5)).toThrow("out of bounds");
    });
  });
});
