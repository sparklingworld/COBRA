"""Auxiliary Module (iii): Collusion analysis — velocity counter, cycle heuristic, and 2-layer GCN (Section V)."""

from __future__ import annotations

import math
import random
from collections import defaultdict
from typing import Iterable, Optional

from cobra_igdctf.config import (
    COLLUSION_MIN_COMPONENT_SIZE,
    COLLUSION_VELOCITY_THRESHOLD_PER_HOUR,
)


def detect_velocity_violations(
    edges: Iterable[tuple[str, str, float]],
    window_seconds: float = 3600.0,
    now_ts: Optional[float] = None,
    threshold: int = COLLUSION_VELOCITY_THRESHOLD_PER_HOUR,
) -> list[dict[str, object]]:
    """Flag camera pairs that corroborate each other more than `threshold` times per hour."""
    edge_list = list(edges)
    if not edge_list:
        return []
    ref_ts = now_ts if now_ts is not None else max(ts for _, _, ts in edge_list)
    cutoff = ref_ts - window_seconds

    pair_counts: dict[tuple[str, str], int] = defaultdict(int)
    for src, dst, ts in edge_list:
        if src == dst or ts < cutoff or ts > ref_ts:
            continue
        pair = (min(src, dst), max(src, dst))
        pair_counts[pair] += 1

    violations = []
    for (u, v), count in sorted(pair_counts.items()):
        if count > threshold:
            violations.append({"pair": [u, v], "count_per_hour": count, "threshold": threshold})
    return violations


def detect_collusive_components(
    edges: Iterable[tuple[str, str]],
    min_size: int = COLLUSION_MIN_COMPONENT_SIZE,
) -> list[dict[str, object]]:
    """Flag connected components of >= 4 cameras whose edge count implies a cycle (|E| >= |V|)."""
    adj: dict[str, set[str]] = defaultdict(set)
    unique_edges: set[tuple[str, str]] = set()
    for u, v in edges:
        if u == v:
            continue
        adj[u].add(v)
        adj[v].add(u)
        unique_edges.add((min(u, v), max(u, v)))

    visited: set[str] = set()
    flagged: list[dict[str, object]] = []

    for node in sorted(adj.keys()):
        if node in visited:
            continue
        comp_nodes: list[str] = []
        stack = [node]
        visited.add(node)
        while stack:
            curr = stack.pop()
            comp_nodes.append(curr)
            for nb in adj[curr]:
                if nb not in visited:
                    visited.add(nb)
                    stack.append(nb)

        comp_set = set(comp_nodes)
        comp_edges = sum(1 for u, v in unique_edges if u in comp_set and v in comp_set)
        if len(comp_nodes) >= min_size and comp_edges >= len(comp_nodes):
            flagged.append(
                {
                    "nodes": sorted(comp_nodes),
                    "node_count": len(comp_nodes),
                    "edge_count": comp_edges,
                    "has_cycle": True,
                }
            )
    return flagged


class TwoLayerGCN:
    """Lightweight pure-Python two-layer Graph Convolutional Network for node collusion scoring."""

    def __init__(self, in_features: int = 4, hidden_dim: int = 8, seed: int = 42) -> None:
        self.in_features = in_features
        self.hidden_dim = hidden_dim
        rng = random.Random(seed)
        scale1 = math.sqrt(2.0 / (in_features + hidden_dim))
        scale2 = math.sqrt(2.0 / (hidden_dim + 1))
        self.w1 = [[rng.gauss(0.0, scale1) for _ in range(hidden_dim)] for _ in range(in_features)]
        self.b1 = [0.0] * hidden_dim
        self.w2 = [rng.gauss(0.0, scale2) for _ in range(hidden_dim)]
        self.b2 = 0.0
        self._trained = False

    @staticmethod
    def _build_normalized_adj(nodes: list[str], edges: Iterable[tuple[str, str]]) -> list[list[float]]:
        idx = {n: i for i, n in enumerate(nodes)}
        n_count = len(nodes)
        adj = [[0.0] * n_count for _ in range(n_count)]
        for i in range(n_count):
            adj[i][i] = 1.0  # self-loops A_hat = A + I
        for u, v in edges:
            if u in idx and v in idx and u != v:
                iu, iv = idx[u], idx[v]
                adj[iu][iv] = 1.0
                adj[iv][iu] = 1.0
        deg = [sum(row) for row in adj]
        inv_sqrt = [1.0 / math.sqrt(d) if d > 0 else 0.0 for d in deg]
        norm = [[0.0] * n_count for _ in range(n_count)]
        for i in range(n_count):
            for j in range(n_count):
                if adj[i][j] > 0:
                    norm[i][j] = inv_sqrt[i] * adj[i][j] * inv_sqrt[j]
        return norm

    @staticmethod
    def extract_node_features(
        nodes: list[str],
        edges: Iterable[tuple[str, str]],
        pair_velocities: Optional[dict[tuple[str, str], float]] = None,
    ) -> list[list[float]]:
        """Extract [normalized_degree, clustering_coeff, max_pair_velocity, triangle_ratio] per node."""
        adj: dict[str, set[str]] = defaultdict(set)
        for u, v in edges:
            if u != v:
                adj[u].add(v)
                adj[v].add(u)

        max_deg = max((len(adj[n]) for n in nodes), default=1) or 1
        feats: list[list[float]] = []
        for u in nodes:
            nbs = list(adj[u])
            deg = len(nbs)
            norm_deg = deg / max(4, max_deg)
            # Local clustering coefficient
            if deg >= 2:
                links = 0
                for i in range(deg):
                    for j in range(i + 1, deg):
                        if nbs[j] in adj[nbs[i]]:
                            links += 1
                clust = (2.0 * links) / (deg * (deg - 1))
            else:
                links = 0
                clust = 0.0
            max_vel = 0.0
            if pair_velocities:
                for v in nbs:
                    key = (min(u, v), max(u, v))
                    max_vel = max(max_vel, pair_velocities.get(key, 0.0) / 10.0)
            tri_ratio = min(1.0, links / 3.0)
            feats.append([min(1.0, norm_deg), clust, min(1.0, max_vel), tri_ratio])
        return feats

    def _forward_with_cache(
        self,
        norm_adj: list[list[float]],
        features: list[list[float]],
    ) -> tuple[list[float], list[list[float]], list[list[float]]]:
        n = len(features)
        # Layer 1: AX * W1 + b1 -> ReLU
        ax = [
            [
                sum(norm_adj[i][k] * features[k][f] for k in range(n))
                for f in range(self.in_features)
            ]
            for i in range(n)
        ]
        h1 = []
        for i in range(n):
            row = []
            for j in range(self.hidden_dim):
                z = sum(ax[i][f] * self.w1[f][j] for f in range(self.in_features)) + self.b1[j]
                row.append(z if z > 0.0 else 0.1 * z)
            h1.append(row)

        # Layer 2: A * H1 * w2 + b2 -> Sigmoid
        ah1 = [
            [
                sum(norm_adj[i][k] * h1[k][j] for k in range(n))
                for j in range(self.hidden_dim)
            ]
            for i in range(n)
        ]
        probs = []
        for i in range(n):
            logit = sum(ah1[i][j] * self.w2[j] for j in range(self.hidden_dim)) + self.b2
            logit = max(-20.0, min(20.0, logit))
            probs.append(1.0 / (1.0 + math.exp(-logit)))
        return probs, ax, h1

    def train_on_synthetic_graphs(self, epochs: int = 80, lr: float = 0.15) -> None:
        """Train the 2-layer GCN on synthetic benign trees vs collusive cycles & cliques."""
        rng = random.Random(123)
        dataset = []
        for idx in range(6):
            # Benign sparse chain/tree (4 nodes, low velocity) -> balanced 4 negative labels
            nodes = [f"b{i}" for i in range(4)]
            edges = [("b0", "b1"), ("b1", "b2"), ("b2", "b3")]
            vels = {(min(u, v), max(u, v)): rng.uniform(0.5, 2.0) for u, v in edges}
            dataset.append(
                (
                    self._build_normalized_adj(nodes, edges),
                    self.extract_node_features(nodes, edges, vels),
                    [0.0] * 4,
                )
            )

            # Collusive 4-node cycle/clique with high velocity (either all edges or single flooded pair)
            c_nodes = [f"c{i}" for i in range(4)]
            c_edges = [("c0", "c1"), ("c1", "c2"), ("c2", "c3"), ("c3", "c0")]
            if idx % 2 == 0:
                c_edges.append(("c0", "c2"))
            if idx % 3 == 0:
                c_vels = {(min(u, v), max(u, v)): 7.0 if (u, v) == ("c0", "c1") else 1.0 for u, v in c_edges}
            else:
                c_vels = {(min(u, v), max(u, v)): rng.uniform(6.0, 12.0) for u, v in c_edges}
            dataset.append(
                (
                    self._build_normalized_adj(c_nodes, c_edges),
                    self.extract_node_features(c_nodes, c_edges, c_vels),
                    [1.0] * 4,
                )
            )

        for _ in range(epochs):
            for norm_adj, feats, labels in dataset:
                probs, ax, h1 = self._forward_with_cache(norm_adj, feats)
                n = len(nodes)
                ah1 = [
                    [
                        sum(norm_adj[i][k] * h1[k][j] for k in range(n))
                        for j in range(self.hidden_dim)
                    ]
                    for i in range(n)
                ]
                d_logits = [(probs[i] - labels[i]) / n for i in range(n)]
                # Backprop Layer 2
                for j in range(self.hidden_dim):
                    grad_w2 = sum(d_logits[i] * ah1[i][j] for i in range(n))
                    self.w2[j] -= lr * grad_w2
                self.b2 -= lr * sum(d_logits)
                # Backprop Layer 1 through A^T and LeakyReLU
                d_ah1 = [[d_logits[i] * self.w2[j] for j in range(self.hidden_dim)] for i in range(n)]
                d_h1 = [
                    [
                        sum(norm_adj[k][i] * d_ah1[k][j] for k in range(n))
                        * (1.0 if h1[i][j] > 0.0 else 0.1)
                        for j in range(self.hidden_dim)
                    ]
                    for i in range(n)
                ]
                for f in range(self.in_features):
                    for j in range(self.hidden_dim):
                        grad_w1 = sum(ax[i][f] * d_h1[i][j] for i in range(n))
                        self.w1[f][j] -= lr * grad_w1
                for j in range(self.hidden_dim):
                    self.b1[j] -= lr * sum(d_h1[i][j] for i in range(n))

        self._trained = True

    def score_nodes(
        self,
        nodes: list[str],
        edges: Iterable[tuple[str, str]],
        pair_velocities: Optional[dict[tuple[str, str], float]] = None,
    ) -> dict[str, float]:
        if not nodes:
            return {}
        if not self._trained:
            self.train_on_synthetic_graphs()
        edge_list = list(edges)
        norm_adj = self._build_normalized_adj(nodes, edge_list)
        feats = self.extract_node_features(nodes, edge_list, pair_velocities)
        probs, _, _ = self._forward_with_cache(norm_adj, feats)
        return {nodes[i]: round(probs[i], 4) for i in range(len(nodes))}


class CollusionAnalyzer:
    """Combines velocity counter, cycle heuristic, and optional 2-layer GCN node scoring."""

    def __init__(self, use_gcn: bool = True) -> None:
        self.gcn = TwoLayerGCN() if use_gcn else None
        if self.gcn is not None:
            self.gcn.train_on_synthetic_graphs()

    def analyze(
        self,
        edges_with_ts: Iterable[tuple[str, str, float]],
        now_ts: Optional[float] = None,
    ) -> dict[str, object]:
        edge_list = list(edges_with_ts)
        velocity_flags = detect_velocity_violations(edge_list, now_ts=now_ts)
        simple_edges = [(u, v) for u, v, _ in edge_list]
        component_flags = detect_collusive_components(simple_edges)

        gcn_scores: dict[str, float] = {}
        if self.gcn is not None and edge_list:
            nodes = sorted({u for u, v, _ in edge_list} | {v for u, v, _ in edge_list})
            pair_counts: dict[tuple[str, str], float] = defaultdict(float)
            for u, v, _ in edge_list:
                if u != v:
                    pair_counts[(min(u, v), max(u, v))] += 1.0
            gcn_scores = self.gcn.score_nodes(nodes, simple_edges, pair_counts)

        flagged = bool(velocity_flags or component_flags)
        return {
            "collusion_flagged": flagged,
            "velocity_violations": velocity_flags,
            "collusive_components": component_flags,
            "gcn_node_scores": gcn_scores,
        }

