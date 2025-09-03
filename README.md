# JSON IP Generator

A Node.js utility for generating sample IP data in JSON format with configurable batch sizes and dynamic IP address generation.

## Features

- **Dynamic IP Generation**: Converts IPv4 addresses to hex format (0xXXXXXXXX)
- **Configurable Batches**: Generate multiple batches with unique UUID batch IDs
- **Flexible Target Count**: Configurable number of targets per batch
- **JSON Output**: Produces properly formatted JSON files
- **Random Public IPs**: Generates only public, non-reserved IP addresses

## Project Structure

```
json-ip-generator/
├── gen-ip-5cve.js      # Main IP generation script
├── package.json         # Node.js dependencies
├── .gitignore          # Git ignore rules
├── README.md           # This file
└── sample_ip.json      # Generated sample output (not tracked in git)
```

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd json-ip-generator
```

2. Install dependencies:
```bash
npm install
```

## Usage

### Basic Usage

Generate IP data with default settings:
```bash
node gen-ip-5cve.js
```

### Configuration

The script can be configured by modifying the constants in `gen-ip-5cve.js`:

- `TARGET_COUNT`: Number of targets per batch (default: 1000)
- `BATCH_COUNT`: Number of batches to generate (default: 1)

### Output Format

The generated JSON follows this structure:
```json
[
  {
    "job_id": "0b3c8cce-091e-4f46-b76e-3b8c06921751",
    "priority": 1,
    "product": "fast_scan",
    "target_count": 1000,
    "targets": [
      {
        "addr": "0x2a22d5ae",
        "ports": [80, 443]
      }
    ],
    "probes": [
      {
        "template_id": "CVE-2019-18935",
        "params_blob": "H4sIAAAAA..."
      }
    ],
    "soft_timeout_ms": 500,
    "hard_timeout_ms": 60000,
    "auth_token": "0de5aef44bb2cd9...",
    "timestamp": "2025-07-31T20:16:39.094325826+05:30",
    "batch_id": "f30ba799-4668-4212-9935-588c3ce24270"
  }
]
```

## IP Address Generation

- **Format**: IPv4 addresses are converted to 8-character hex format (0xXXXXXXXX)
- **Scope**: Only public, non-reserved IP addresses are generated
- **Uniqueness**: Each batch gets unique IP addresses
- **Ports**: Each target includes ports 80 and 443

## Batch Management

- **Batch IDs**: Each batch gets a unique UUID instead of sequential numbers
- **Independent Generation**: Each batch contains unique IP addresses
- **Scalability**: Can generate thousands of batches for large datasets

## Use Cases

- **Testing**: Generate sample data for development and testing
- **Data Simulation**: Create realistic IP datasets for analysis
- **Load Testing**: Generate large volumes of IP data for performance testing
- **Data Pipeline Testing**: Validate data processing workflows

## File Management

- **Output**: Generated files are saved as `sample_ip.json`
- **Git Tracking**: Generated files are excluded from git via `.gitignore`
- **Regeneration**: Run the script anytime to generate new data

## Dependencies

- `uuid`: For generating unique batch IDs
- Node.js built-in modules: `fs`, `path`

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## License

This project is for internal use and testing purposes.

## Support

For questions or issues, please contact the development team or create an issue in the repository.
