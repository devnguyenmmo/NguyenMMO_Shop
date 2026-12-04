import time
import requests
import statistics
import concurrent.futures

BASE_URL = "http://127.0.0.1:5000"

def get_latency():
    start = time.perf_counter()
    try:
        response = requests.get(BASE_URL)
        end = time.perf_counter()
        return (end - start) * 1000  # ms
    except Exception as e:
        print(f"Request failed: {e}")
        return None

def run_benchmark(num_requests=100):
    latencies = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(get_latency) for _ in range(num_requests)]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res is not None:
                latencies.append(res)
    
    if not latencies:
        print("No successful requests")
        return

    latencies.sort()
    p95 = latencies[int(len(latencies) * 0.95)]
    p99 = latencies[int(len(latencies) * 0.99)]
    avg = statistics.mean(latencies)
    
    print(f"Results for {len(latencies)} requests:")
    print(f"Average: {avg:.2f}ms")
    print(f"P95: {p95:.2f}ms")
    print(f"P99: {p99:.2f}ms")

if __name__ == "__main__":
    run_benchmark()
