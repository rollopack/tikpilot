# Client inventory export

Generate an Excel `.xlsx` file from the Tikpilot² database without modifying
the database or the web application.

## Usage

From the project root:

```bash
python3 -m pip install -r tools/client-inventory-export/requirements.txt
python3 tools/client-inventory-export/export_client_inventory.py
```

The file is written to this directory with the current date in its name. You
can choose different input and output paths:

```bash
python3 tools/client-inventory-export/export_client_inventory.py \
  --database /percorso/tikpilot.db \
  --output /percorso/dotazioni.xlsx
```

If `--database` is omitted, the tool reads `DATA_DIR/tikpilot.db` from `.env`,
or `data/tikpilot.db` when `DATA_DIR` is not set.

## Workbook columns

- **Customer**: the part of the device name before the first `-`.
- **Description**: the part of the device name after the first `-`.
- **Model**: the readable alias, when defined; otherwise the model detected
  from RouterOS. Built-in mappings and local entries in
  `DATA_DIR/model_aliases.local.json` are used.
- **Review**: contains `✓` if the device has never passed a check
  (`last_seen` is absent); otherwise it is blank.
- **Invoice**: left blank for completion.

The workbook contains one row for every device configured in Tikpilot²,
regardless of its status or whether it has been checked.
