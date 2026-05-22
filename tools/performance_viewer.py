#!/usr/bin/env python3
import pandas as pd
import os

def view_performance_log():
    """Show the performance log"""
    excel_file = "classifier_performance_log.xlsx"
    
    if not os.path.exists(excel_file):
        print("Results file not found!")
        return
    
    df = pd.read_excel(excel_file, engine='openpyxl')
    
    if df.empty:
        print("Results file is empty!")
        return
    
    print("=== CLASSIFIER PERFORMANCE LOG ===\n")
    
    # Group by run name
    summary = df.groupby('Run_Name').agg({
        'Time_ms': ['mean', 'min', 'max', 'std', 'count'],
        'Coverage_percent': 'first',
        'Timestamp': 'first'
    }).round(2)
    
    # Rename columns for readability
    summary.columns = [
        'Avg_Time_ms', 'Min_Time_ms', 'Max_Time_ms', 'Std_Time_ms', 'Num_Runs',
        'Coverage_percent', 'First_Run_Time'
    ]
    
    # Sort by average time
    summary = summary.sort_values('Avg_Time_ms')
    
    print("Summary of all runs (sorted by speed):")
    print("=" * 80)
    for run_name, row in summary.iterrows():
        print(f"\n{run_name}:")
        print(f"  Average time: {row['Avg_Time_ms']:.2f} ms")
        print(f"  Range: {row['Min_Time_ms']:.2f} - {row['Max_Time_ms']:.2f} ms")
        print(f"  Std deviation: {row['Std_Time_ms']:.2f} ms")
        print(f"  Iterations: {row['Num_Runs']}")
        print(f"  Coverage: {row['Coverage_percent']:.2f}%")
        print(f"  First iteration: {row['First_Run_Time']}")
    
    # Compare with the best result
    if len(summary) > 1:
        best_run = summary.iloc[0]
        worst_run = summary.iloc[-1]
        improvement = ((worst_run['Avg_Time_ms'] - best_run['Avg_Time_ms']) / worst_run['Avg_Time_ms']) * 100
        
        print(f"\n=== COMPARISON ===")
        print(f"Best result: {summary.index[0]} ({best_run['Avg_Time_ms']:.2f} ms)")
        print(f"Worst result: {summary.index[-1]} ({worst_run['Avg_Time_ms']:.2f} ms)")
        print(f"Improvement: {improvement:.1f}%")
    
    print(f"\nTotal runs: {len(summary)}")
    print(f"Total iterations: {len(df)}")
    print(f"\nDetailed data in: {excel_file}")

if __name__ == "__main__":
    view_performance_log()
