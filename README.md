# pymssql Static Analyzer

A static analyzer that finds SQL injection risks in the Bullwheel Frappe app, which queries SQL Server through a pymssql wrapper. It reads Python source only and never connects to a database.

## How it works

1. **Find sinks:** every call to the wrapper's `sql()` method, plus any direct pymssql call that bypasses it.
2. **Audit the wrapper:** check that query parameters are never formatted into the SQL text.
3. **Rebuild queries:** model each query as constant SQL with holes for variable parts, following helper methods, class attributes and guards such as allow-list checks.
4. **Trace sources:** follow each untrusted value back through its callers to request data.
5. **Classify and report:** rate each value by where it lands in the SQL, and write the results.

## Usage

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). Run commands from the project root.

By default, the code to analyze goes in `test_project_directory/`. Set the location of the wrapper's source file (`wrapper_path` and `package_roots`), along with sources and sanitizers, in [`src/config.yaml`](src/config.yaml).

### Analyze

```sh
uv run python src/main.py
```

| Output | Contents |
|---|---|
| `sink_sites.csv` | Every sink site, without verdicts |
| `findings.csv` | Every site, with its verdict and reason |
| `findings.sarif` | Findings in SARIF 2.1.0 |

### Score against hand labels

```sh
uv run python src/score.py template test_project_directory evaluation/labels/original_labels.csv
# Label the sites (see Labeling below), then:
uv run python src/score.py score
```

To score other tools, add their SARIF files to [`evaluation/evaluation.yaml`](evaluation/evaluation.yaml). Results go to `evaluation/results.csv` and `evaluation/errors.csv`.

### Labeling

The label sheet is the "answer key" that tools are scored against.

1. Finish changing `src/config.yaml` and the analyzer first, so the tool is not tuned to the labels.
2. Generate the sheet with the `template` command. It has one row per sink site and no verdicts.
3. Fill in the columns below for every row, without looking at `findings.csv` or `findings.sarif`.
4. Optionally, re-label the sites on a fresh sheet without looking at the first labels, to check consistency.

| Column | What to enter |
|---|---|
| `label` | Required. `safe`: no untrusted data can change the query's structure. `vulnerable`: it can. `risky-but-guarded`: untrusted data shapes the SQL text, but a guard stops misuse. |
| `pattern` | One of the pattern names below |
| `source` | Where the untrusted value comes from; blank if there is none |
| `build_lines` | Lines that build the query, such as `80-86; helpers.py:12-20`. No file name means the sink's file. For `vulnerable` sites, list only the lines the untrusted value passes through. |
| `notes` | Why you chose the label |

#### Scoring rules

Sites may share query-building code, so each warning is counted once:

| Where the warning lands | How it scores |
|---|---|
| A `sql()` call | That site |
| A line that only one site lists in `build_lines` | That site |
| A shared line that a vulnerable site lists | A true positive for that site; the safe sites sharing it are not penalized |
| A shared line that only safe sites list | One false positive, however many sites share it |
| Any other line | One false positive |

`risky-but-guarded` sites are scored as safe. Findings in files listed under `ignored_paths` in `evaluation.yaml`, such as migration patches, are dropped for every tool. Settle these rules and the label sheet before running other tools. A warning on a correct line for the wrong reason still counts, so spot-check each tool's true positives.

#### Pattern names

Use these exact names in the `pattern` column, since scores are grouped by it. A pattern describes how a query is built, not whether it is safe; `label` records that. If several fit a site, use the riskiest and mention the others in `notes`.

| Pattern | Meaning |
|---|---|
| `constant query` | The SQL text is fixed; any values are passed as parameters |
| `placeholder list` | A generated list of `%s`, such as for `IN` or `VALUES` |
| `configuration-built` | Assembled only from developer-written settings |
| `dynamic identifier` | A table or column name varies |
| `dynamic ORDER BY` | The sort column or direction varies |
| `dynamic pagination` | `OFFSET`, `FETCH` or `TOP` values are placed in the text |
| `dynamic filter` | `WHERE` conditions are assembled from input |
| `concatenated literal` | A value is placed in the text where a parameter should be used |
| `dynamic execution` | The query uses `EXEC` or `sp_executesql` |

### Test

```sh
uv run python -m unittest discover -s tests -t .
```

## Limitations

Second-order injection, `frappe.enqueue` and the contents of nested `EXEC` strings are not analyzed. Framework behavior that is not modeled, such as a Frappe API that converts argument types before calling app code, can cause false positives.

## Literature

The design draws on these papers. None of them analyzes Python; as they do for their languages, the analyzer first parses the source into a syntax tree, using Python's `ast` library.

| Paper | Used for |
|---|---|
| Livshits and Lam, *Finding Security Vulnerabilities in Java Applications with Static Analysis*, USENIX Security 2005 | Sink, source and sanitizer specification; context sensitivity |
| Jovanovic, Kruegel and Kirda, *Pixy: A Static Analysis Tool for Detecting Web Application Vulnerabilities*, IEEE S&P 2006 | Constant tracking, path pruning, conservative defaults |
| Xie and Aiken, *Static Detection of Security Vulnerabilities in Scripting Languages*, USENIX Security 2006 | Symbolic evaluation, guard recognition, ablation |
| Gould, Su and Devanbu, *Static Checking of Dynamically Generated Queries in Database Applications*, ICSE 2004 | Query hotspots and query models |
| Halfond and Orso, *AMNESIA: Analysis and Monitoring for NEutralizing SQL-Injection Attacks*, ASE 2005 | Query models with placeholders; reading SQL as the database does |
| Wassermann and Su, *Sound and Precise Analysis of Web Applications for Injection Vulnerabilities*, PLDI 2007 | Classifying where untrusted values land |
| Gupta, Govil and Singh, *Static Analysis Approaches to Detect SQL Injection and Cross Site Scripting Vulnerabilities in Web Applications: A Survey*, ICRAIE 2014 | Terminology |

The attack type names in reports come from Halfond, Viegas and Orso, *A Classification of SQL Injection Attacks and Countermeasures*, 2006.
