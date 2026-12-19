#!/bin/bash
set -e

# =============================================================================
# OSS IQ CLI - Docker Entrypoint
# =============================================================================
# Shows usage and runs the command
# =============================================================================

# Colors for output (disable if not a terminal)
if [ -t 1 ]; then
    GREEN='\033[0;32m'
    NC='\033[0m' # No Color
else
    GREEN=''
    NC=''
fi

# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------

print_info() {
    echo -e "${GREEN}INFO:${NC} $1"
}

show_usage() {
    cat << 'EOF'
OSS IQ CLI - Docker Usage

OPTIONAL ENVIRONMENT VARIABLES:
  OSSIQ_VERBOSE         Enable verbose output (true/false)
  OSSIQ_PRESENTATION    Output format: console, html (default: console)
  OSSIQ_OUTPUT          Output file path (for html/json exports)

USAGE EXAMPLES:

  # Scan a local project (mount it to /project)
  docker run --rm \
    -v /path/to/project:/project:ro \
    ossiq/ossiq-cli status /project

  # Generate HTML report
  docker run --rm \
    -v /path/to/project:/project:ro \
    -v /path/to/output:/output \
    ossiq/ossiq-cli status -p html -o /output/report.html /project

  # Export to JSON
  docker run --rm \
    -v /path/to/project:/project:ro \
    -v /path/to/output:/output \
    ossiq/ossiq-cli export -f json -o /output/data.json /project

  # Show help
  docker run --rm ossiq/ossiq-cli --help
  docker run --rm ossiq/ossiq-cli status --help

For more information: https://github.com/ossiq/ossiq

EOF
}

# -----------------------------------------------------------------------------
# Main Execution
# -----------------------------------------------------------------------------

main() {
    # Show usage if explicitly requested
    if [[ "${1:-}" == "help" || "${1:-}" == "--usage" ]]; then
        show_usage
        exit 0
    fi

    # Log startup in verbose mode
    if [ "${OSSIQ_VERBOSE:-false}" = "true" ]; then
        print_info "Starting OSS IQ CLI"
        print_info "Working directory: $(pwd)"
        print_info "Command: ossiq $*"
    fi

    # Execute the CLI command
    # Pass all arguments directly to ossiq
    exec ossiq "$@"
}

# Run main with all script arguments
main "$@"
