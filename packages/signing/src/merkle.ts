/**
 * Merkle tree for package content integrity.
 *
 * Self-contained implementation providing full tree construction
 * and proof generation/verification.
 */

import { createHash } from "node:crypto";

export interface MerkleTree {
  root: string;
  leaves: string[];
  layers: string[][];
}

export interface MerkleProof {
  leaf: string;
  leafIndex: number;
  siblings: Array<{
    hash: string;
    position: "left" | "right";
  }>;
  root: string;
}

/**
 * Hash a single chunk to create a leaf node.
 */
function hashLeaf(data: string): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Hash two nodes to create a parent node.
 */
function hashPair(left: string, right: string): string {
  return createHash("sha256")
    .update(left + right)
    .digest("hex");
}

/**
 * Build a complete Merkle tree from content chunks.
 */
export function buildMerkleTree(chunks: string[]): MerkleTree {
  if (chunks.length === 0) {
    const emptyHash = hashLeaf("");
    return { root: emptyHash, leaves: [emptyHash], layers: [[emptyHash]] };
  }

  const leaves = chunks.map(hashLeaf);
  const layers: string[][] = [leaves];

  let currentLayer = leaves;
  while (currentLayer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < currentLayer.length; i += 2) {
      const left = currentLayer[i];
      const right = i + 1 < currentLayer.length ? currentLayer[i + 1] : currentLayer[i];
      nextLayer.push(hashPair(left, right));
    }
    layers.push(nextLayer);
    currentLayer = nextLayer;
  }

  return {
    root: currentLayer[0],
    leaves,
    layers,
  };
}

/**
 * Compute the Merkle root hash for content chunks.
 */
export function computeMerkleRoot(chunks: string[]): string {
  return buildMerkleTree(chunks).root;
}

/**
 * Generate a Merkle proof for a specific leaf.
 */
export function generateMerkleProof(
  tree: MerkleTree,
  leafIndex: number,
): MerkleProof {
  if (leafIndex < 0 || leafIndex >= tree.leaves.length) {
    throw new Error(`Leaf index ${leafIndex} out of bounds (0-${tree.leaves.length - 1})`);
  }

  const siblings: MerkleProof["siblings"] = [];
  let currentIndex = leafIndex;

  for (let layerIdx = 0; layerIdx < tree.layers.length - 1; layerIdx++) {
    const layer = tree.layers[layerIdx];
    const isRight = currentIndex % 2 === 1;
    const siblingIndex = isRight ? currentIndex - 1 : currentIndex + 1;

    if (siblingIndex < layer.length) {
      siblings.push({
        hash: layer[siblingIndex],
        position: isRight ? "left" : "right",
      });
    } else {
      // Odd layer — duplicate the last node
      siblings.push({
        hash: layer[currentIndex],
        position: "right",
      });
    }

    currentIndex = Math.floor(currentIndex / 2);
  }

  return {
    leaf: tree.leaves[leafIndex],
    leafIndex,
    siblings,
    root: tree.root,
  };
}

/**
 * Verify a Merkle proof.
 */
export function verifyMerkleProof(proof: MerkleProof): boolean {
  let currentHash = proof.leaf;

  for (const sibling of proof.siblings) {
    if (sibling.position === "left") {
      currentHash = hashPair(sibling.hash, currentHash);
    } else {
      currentHash = hashPair(currentHash, sibling.hash);
    }
  }

  return currentHash === proof.root;
}
