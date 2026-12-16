import csv
import json
import os
import sys

def write_csv(rows, out_path):
    if not rows:
        return
    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

def main():
    results_dir = sys.argv[1] if len(sys.argv) > 1 else "results"
    mig_json = os.path.join(results_dir, "migration_bench.json")
    search_json = os.path.join(results_dir, "search_bench.json")

    try:
        import matplotlib.pyplot as plt
        has_mpl = True
    except ImportError:
        has_mpl = False

    if os.path.exists(mig_json):
        with open(mig_json) as f:
            mig_data = json.load(f)
        write_csv(mig_data, os.path.join(results_dir, "migration_bench.csv"))
        print("\n=== Migration Benchmark Summary ===")
        for r in mig_data:
            print(
                f"{r['label']:>5} | obj={r['object_bytes']:>11}B | rewrap={r['rewrap_bytes']:>5}B | "
                f"baseline={r['baseline_bytes']:>11}B | eta_bw={r['eta_bw_pct']:.4f}% | "
                f"rw_p50={r['rewrap_p50_ms']:.2f}ms | bl_p50={r['baseline_p50_ms']:.2f}ms | speedup={r['speedup_x']:.1f}x"
            )

        if has_mpl:
            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
            labels = [r["label"] for r in mig_data]
            x = range(len(labels))
            width = 0.35

            ax1.bar([i - width / 2 for i in x], [r["baseline_bytes"] / (1024 * 1024) for r in mig_data], width, label="Full Re-Encryption")
            ax1.bar([i + width / 2 for i in x], [r["rewrap_bytes"] / (1024 * 1024) for r in mig_data], width, label="PQWrap In-Place")
            ax1.set_yscale("log")
            ax1.set_xticks(list(x))
            ax1.set_xticklabels(labels)
            ax1.set_ylabel("Bytes Transferred (MB, log scale)")
            ax1.set_title("Network Transfer: Full Re-Encrypt vs. PQWrap")
            ax1.legend()
            ax1.grid(True, linestyle="--", alpha=0.4)

            ax2.bar([i - width / 2 for i in x], [r["baseline_p50_ms"] for r in mig_data], width, label="Full Re-Encrypt (p50)")
            ax2.bar([i + width / 2 for i in x], [r["rewrap_p50_ms"] for r in mig_data], width, label="PQWrap In-Place (p50)")
            ax2.set_yscale("log")
            ax2.set_xticks(list(x))
            ax2.set_xticklabels(labels)
            ax2.set_ylabel("Latency (ms, log scale)")
            ax2.set_title("Migration Latency: Full Re-Encrypt vs. PQWrap")
            ax2.legend()
            ax2.grid(True, linestyle="--", alpha=0.4)

            plt.tight_layout()
            plt.savefig(os.path.join(results_dir, "migration_comparison.png"), dpi=200)
            plt.close()

    if os.path.exists(search_json):
        with open(search_json) as f:
            search_data = json.load(f)
        write_csv(search_data, os.path.join(results_dir, "search_bench.csv"))
        print("\n=== Blind-Index Search Benchmark Summary ===")
        for r in search_data:
            print(
                f"docs={r['num_docs']:>7} | idx={r['index_time_ms']:>8.1f}ms | db={r['index_bytes']//1024:>6}KB | "
                f"q_p50={r['query_p50_ms']:.3f}ms | q_p95={r['query_p95_ms']:.3f}ms | q_p99={r['query_p99_ms']:.3f}ms"
            )

        if has_mpl:
            fig, ax = plt.subplots(figsize=(7, 5))
            ax.plot([r["num_docs"] for r in search_data], [r["query_p50_ms"] for r in search_data], marker="o", label="PQWrap Blind-Index p50 (ms)")
            ax.plot([r["num_docs"] for r in search_data], [r["query_p99_ms"] for r in search_data], marker="s", label="PQWrap Blind-Index p99 (ms)")
            ax.set_xscale("log")
            ax.set_xlabel("Indexed Documents (log scale)")
            ax.set_ylabel("Query Latency (ms)")
            ax.set_title("Tenant-Isolated HMAC-SHA3-256 Blind-Index Query Latency")
            ax.legend()
            ax.grid(True, linestyle="--", alpha=0.4)
            plt.tight_layout()
            plt.savefig(os.path.join(results_dir, "search_latency.png"), dpi=200)
            plt.close()

if __name__ == "__main__":
    main()
