# Export dotazioni per cliente

Genera un file Excel `.xlsx` dal database Tikpilot, senza modificare il
database o l'applicazione web.

## Uso

Dalla cartella principale del progetto:

```bash
python3 -m pip install -r tools/client-inventory-export/requirements.txt
python3 tools/client-inventory-export/export_client_inventory.py
```

Il file viene creato in questa cartella con la data nel nome. È possibile
indicare percorsi diversi per il database e il file generato:

```bash
python3 tools/client-inventory-export/export_client_inventory.py \
  --database /percorso/tikpilot.db \
  --output /percorso/dotazioni.xlsx
```

Se non viene specificato `--database`, usa `DATA_DIR/tikpilot.db` dal file
`.env`, oppure `data/tikpilot.db` se `DATA_DIR` non è configurato.

## Contenuto

- **Cliente**: parte del campo Nome prima del primo `-`.
- **Descrizione**: parte del campo Nome dopo il primo `-`.
- **Modello**: alias leggibile, se definito; altrimenti il nome RouterOS
  rilevato. Usa le corrispondenze integrate e quelle locali in
  `DATA_DIR/model_aliases.local.json`.
- **Dubbio**: spunta `✓` se il dispositivo non ha mai superato una verifica
  (`last_seen` assente); altrimenti resta vuoto.
- **Fattura**: lasciato vuoto per la compilazione.

È inclusa una riga per ogni dispositivo configurato in Tikpilot,
indipendentemente dallo stato o dal fatto che sia già stato verificato.
