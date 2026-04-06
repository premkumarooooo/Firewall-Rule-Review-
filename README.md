--output ./my-folder    # change output folder
--top 50                # only analyse first 50 rules (useful for large configs)
--no-pdf                # skip PDF generation
--no-xlsx               # skip Excel generation
--no-html               # skip HTML generation

-----------------------------------------------------------------------------------------------------------------------
# For a Palo Alto config:
python3 fw.audit.py --type paloalto --file your-config.xml

# For a FortiGate config:
python3 fw.audit.py --type fortigate --file your-config.conf

---------------------------------------------------------------------------------------------------------------
