from src.campaign import main

if __name__ == "__main__":
    scen, fresh, window, thr = main()
    pct = lambda x: "  n/a " if x is None else f"{100*x:6.2f}%"
    print(f"{'scenario':<12}{'attacks':>9}{'detect':>9}{'genuine':>9}{'FP':>8}{'outages':>9}{'alarms':>7}")
    for r in scen:
        na = sum(r[f'{k}_n'] for k in ('duplicate','replay','tampered'))
        print(f"{r['scenario']:<12}{na:>9}{pct(r['attack_detection_rate']):>9}{r['genuine_n']:>9}"
              f"{pct(r['fp_rate']):>8}{str(r['outages_detected'])+'/'+str(r['outages']):>9}{r['link_false_alarms']:>7}")
    for title, rows in (("freshness", fresh), ("window", window), ("outage threshold", thr)):
        print(f"\nsweep {title}:")
        for r in rows:
            print(f"  {r['param']:>4}  FP={pct(r['fp_rate'])}  detect={pct(r['attack_detection_rate'])}"
                  f"  alarms={r['link_false_alarms']}  lat={r['detect_latency_mean']}")
