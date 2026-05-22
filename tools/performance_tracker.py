#!/usr/bin/env python3
import pandas as pd
import subprocess
import time
import re
import os
from datetime import datetime

def run_classifier():
    """Run the classifier and measure elapsed time"""
    pcap_file = os.environ.get("PCAP_FILE", "test.pcap")
    build_dir = os.environ.get("BUILD_DIR", "./build")
    cmd = [f"{build_dir}/pcap_analyzer", pcap_file]

    result = subprocess.run(cmd, capture_output=True, text=True, cwd=".")
    
    output = result.stdout
    
    # Extract the elapsed time from the program output
    time_match = re.search(r'Elapsed wall-clock time: (\d+\.\d+) ms \(([\d.]+) s\)', output.strip())
    
    if time_match:
        elapsed_ms = float(time_match.group(1))
        elapsed_s = float(time_match.group(2))
    else:
        # Fallback parsing
        time_match = re.search(r'Elapsed wall-clock time: (\d+) ms \(([\d.]+) s\)', output.strip())
        if time_match:
            elapsed_ms = float(time_match.group(1))
            elapsed_s = float(time_match.group(2))
        else:
            return 0, 0, output
    
    return elapsed_s, elapsed_ms, output

def load_existing_results(filename):
    """Load existing results"""
    if os.path.exists(filename):
        try:
            return pd.read_excel(filename, engine='openpyxl')
        except:
            return pd.DataFrame()
    else:
        return pd.DataFrame()

def save_results(df, filename):
    """Save results to Excel"""
    df.to_excel(filename, index=False, engine='openpyxl')

def main():
    import sys
    
    # Take the run name from arguments or ask for it
    if len(sys.argv) > 1:
        run_name = sys.argv[1]
    else:
        run_name = input("Enter a run name (e.g. 'baseline', 'optimization_v1', 'fix_memory'): ").strip()
        if not run_name:
            run_name = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    
    print(f"\nRunning the classifier for run: '{run_name}'")
    
    results = []
    
    # Number of iterations
    num_runs = 5  # 5 iterations by default to keep it fast
    if len(sys.argv) > 2:
        try:
            num_runs = int(sys.argv[2])
        except:
            pass
    else:
        try:
            user_input = input("Number of iterations (Enter for 5): ").strip()
            if user_input:
                num_runs = int(user_input)
        except:
            pass
    
    for i in range(num_runs):
        print(f"Iteration #{i+1}/{num_runs}...")
        elapsed_s, elapsed_ms, output = run_classifier()
        
        # Extract statistics
        packets_match = re.search(r'Analysis complete: (\d+) packets processed', output)
        matched_match = re.search(r'Classification summary: (\d+) matched packets', output)
        coverage_match = re.search(r'Coverage: ([\d.]+)% of packets assigned to a rule', output)
        
        packets = int(packets_match.group(1)) if packets_match else 0
        matched = int(matched_match.group(1)) if matched_match else 0
        coverage = float(coverage_match.group(1)) if coverage_match else 0
        
        results.append({
            'Run_Name': run_name,
            'Run_Number': i + 1,
            'Timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'Time_ms': elapsed_ms,
            'Packets_processed': packets,
            'Matched_packets': matched,
            'Coverage_percent': coverage
        })
        
        print(f"  Time: {elapsed_ms:.2f} ms")
        time.sleep(0.2)
    
    # Build a DataFrame with the new results
    new_df = pd.DataFrame(results)
    
    # Output file name
    excel_file = "classifier_performance_log.xlsx"
    
    # Load existing results
    existing_df = load_existing_results(excel_file)
    
    # Merge results
    if not existing_df.empty:
        combined_df = pd.concat([existing_df, new_df], ignore_index=True)
    else:
        combined_df = new_df
    
    # Save merged results
    save_results(combined_df, excel_file)
    
    # Compute statistics for the current run
    avg_time = new_df['Time_ms'].mean()
    min_time = new_df['Time_ms'].min()
    max_time = new_df['Time_ms'].max()
    std_time = new_df['Time_ms'].std()
    
    print(f"\nResults for run '{run_name}':")
    print(f"Average time: {avg_time:.2f} ms")
    print(f"Min time: {min_time:.2f} ms")
    print(f"Max time: {max_time:.2f} ms")
    print(f"Std deviation: {std_time:.2f} ms")
    print(f"Coverage: {new_df['Coverage_percent'].iloc[0]:.2f}%")
    
    print(f"\nResults appended to: {excel_file}")
    print(f"Total records in file: {len(combined_df)}")

if __name__ == "__main__":
    main()
