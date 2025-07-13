#!/bin/bash

# Performance Benchmark Script for 0eMG!
# This script compares the performance of optimized vs debug builds

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
BENCHMARK_DURATION=10  # seconds
BENCHMARK_ITERATIONS=3
TEMP_DIR="./benchmark_temp"
RESULTS_FILE="benchmark_results.txt"

echo -e "${BLUE}🚀 0eMG! Performance Benchmark${NC}"
echo "=================================="

# Create temp directory
mkdir -p "$TEMP_DIR"

# Function to clean up
cleanup() {
    echo -e "${YELLOW}Cleaning up...${NC}"
    rm -rf "$TEMP_DIR"
    # Kill any remaining processes
    pkill -f oemg-debug 2>/dev/null || true
    pkill -f oemg 2>/dev/null || true
}

# Set up cleanup on exit
trap cleanup EXIT

# Function to run benchmark
run_benchmark() {
    local binary="$1"
    local label="$2"
    local output_file="$TEMP_DIR/${label}_output.txt"
    local stats_file="$TEMP_DIR/${label}_stats.txt"
    
    echo -e "${BLUE}Testing $label...${NC}"
    
    # Run the binary for specified duration and capture output
    timeout "$BENCHMARK_DURATION" "$binary" -hash md5 -min 5 -max 8 -base "test" run > "$output_file" 2>&1 || true
    
    # Extract performance metrics from output
    if [[ -f "$output_file" ]]; then
        # Look for the last hash rate reported
        local hash_rate=$(grep -oE '[0-9]+\.[0-9]+ hash/s' "$output_file" | tail -1 | cut -d' ' -f1)
        
        # If we found a hash rate, record it
        if [[ -n "$hash_rate" ]]; then
            echo "$hash_rate" >> "$stats_file"
        else
            echo "0.0" >> "$stats_file"
        fi
    else
        echo "0.0" >> "$stats_file"
    fi
}

# Function to calculate statistics
calculate_stats() {
    local stats_file="$1"
    local label="$2"
    
    if [[ -f "$stats_file" ]]; then
        local values=$(cat "$stats_file" | tr '\n' ' ')
        local count=$(cat "$stats_file" | wc -l)
        local sum=$(echo "$values" | awk '{sum=0; for(i=1;i<=NF;i++) sum+=$i; print sum}')
        local avg=$(echo "scale=2; $sum / $count" | bc -l)
        local max=$(echo "$values" | awk '{max=$1; for(i=2;i<=NF;i++) if($i>max) max=$i; print max}')
        local min=$(echo "$values" | awk '{min=$1; for(i=2;i<=NF;i++) if($i<min) min=$i; print min}')
        
        echo "$label Average: $avg hash/s"
        echo "$label Max: $max hash/s"
        echo "$label Min: $min hash/s"
        echo "$avg" > "$TEMP_DIR/${label}_avg.txt"
    else
        echo "$label: No data available"
        echo "0.0" > "$TEMP_DIR/${label}_avg.txt"
    fi
}

# Check if binaries exist
if [[ ! -f "oemg" ]]; then
    echo -e "${RED}Error: Optimized binary 'oemg' not found. Run 'make optimized' first.${NC}"
    exit 1
fi

if [[ ! -f "oemg-debug" ]]; then
    echo -e "${RED}Error: Debug binary 'oemg-debug' not found. Run 'make debug' first.${NC}"
    exit 1
fi

# Display binary information
echo -e "${YELLOW}Binary Information:${NC}"
echo "Optimized binary size: $(du -h oemg | cut -f1)"
echo "Debug binary size: $(du -h oemg-debug | cut -f1)"
echo ""

# Run benchmarks
echo -e "${YELLOW}Running benchmarks (${BENCHMARK_ITERATIONS} iterations of ${BENCHMARK_DURATION}s each)...${NC}"
echo ""

for i in $(seq 1 $BENCHMARK_ITERATIONS); do
    echo -e "${GREEN}Iteration $i/$BENCHMARK_ITERATIONS${NC}"
    
    # Test optimized version
    run_benchmark "./oemg" "optimized"
    
    # Test debug version
    run_benchmark "./oemg-debug" "debug"
    
    # Small delay between iterations
    sleep 1
done

# Calculate and display results
echo ""
echo -e "${YELLOW}Performance Results:${NC}"
echo "===================="

calculate_stats "$TEMP_DIR/optimized_stats.txt" "Optimized"
calculate_stats "$TEMP_DIR/debug_stats.txt" "Debug"

# Calculate performance improvement
if [[ -f "$TEMP_DIR/optimized_avg.txt" && -f "$TEMP_DIR/debug_avg.txt" ]]; then
    optimized_avg=$(cat "$TEMP_DIR/optimized_avg.txt")
    debug_avg=$(cat "$TEMP_DIR/debug_avg.txt")
    
    if [[ $(echo "$debug_avg > 0" | bc -l) -eq 1 ]]; then
        improvement=$(echo "scale=2; (($optimized_avg - $debug_avg) / $debug_avg) * 100" | bc -l)
        echo ""
        echo -e "${GREEN}Performance Improvement: ${improvement}%${NC}"
        
        if [[ $(echo "$improvement > 0" | bc -l) -eq 1 ]]; then
            echo -e "${GREEN}✅ Optimized version is faster!${NC}"
        else
            echo -e "${RED}❌ Debug version performed better.${NC}"
        fi
    else
        echo -e "${RED}❌ Could not calculate performance improvement (debug avg is 0)${NC}"
    fi
fi

# Binary size comparison
optimized_size=$(stat -c%s oemg)
debug_size=$(stat -c%s oemg-debug)
size_reduction=$(echo "scale=2; ((1 - $optimized_size / $debug_size) * 100)" | bc -l)

echo ""
echo -e "${YELLOW}Binary Size Comparison:${NC}"
echo "======================="
echo "Optimized: $(du -h oemg | cut -f1)"
echo "Debug: $(du -h oemg-debug | cut -f1)"
echo -e "${GREEN}Size reduction: ${size_reduction}%${NC}"

# Save results to file
{
    echo "0eMG! Performance Benchmark Results"
    echo "Generated on: $(date)"
    echo "======================================="
    echo ""
    echo "Binary Sizes:"
    echo "Optimized: $(du -h oemg | cut -f1)"
    echo "Debug: $(du -h oemg-debug | cut -f1)"
    echo "Size reduction: ${size_reduction}%"
    echo ""
    echo "Performance Results:"
    calculate_stats "$TEMP_DIR/optimized_stats.txt" "Optimized"
    calculate_stats "$TEMP_DIR/debug_stats.txt" "Debug"
    
    if [[ -f "$TEMP_DIR/optimized_avg.txt" && -f "$TEMP_DIR/debug_avg.txt" ]]; then
        optimized_avg=$(cat "$TEMP_DIR/optimized_avg.txt")
        debug_avg=$(cat "$TEMP_DIR/debug_avg.txt")
        
        if [[ $(echo "$debug_avg > 0" | bc -l) -eq 1 ]]; then
            improvement=$(echo "scale=2; (($optimized_avg - $debug_avg) / $debug_avg) * 100" | bc -l)
            echo "Performance Improvement: ${improvement}%"
        fi
    fi
} > "$RESULTS_FILE"

echo ""
echo -e "${GREEN}Results saved to ${RESULTS_FILE}${NC}"
echo -e "${BLUE}Benchmark complete!${NC}"