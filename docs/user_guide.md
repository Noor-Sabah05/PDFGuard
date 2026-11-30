# Using the PDFGuard workspace

1. Open [the local workspace](http://127.0.0.1:8001/ui/) in Chrome and sign in as `noor` to work as an analyst.
2. In **Analyze a PDF**, choose an approved fixture and select **Analyze file**. The default limit is 10 MiB. A repeat upload by the same analyst opens the existing case. The evaluation command in the [README](../README.md) can generate safe examples under `reports/samples/`.
3. In **Case history**, filter by filename, SHA-256, status or severity. Select the filename to see metadata, indicators and their locations, contributing rules, recommended action and analysis history.
4. Compare `B01_benign.pdf` with `I01_informational.pdf`. Under the initial rules both are low severity. The first has no findings. The second contains an attachment worth 20 points, below the medium threshold of 30. An encrypted file has no score and needs manual review.
5. Select **Export JSON** to download the case evidence and content hash. The report includes the filename and extracted metadata, which may identify the author. Use synthetic fixtures for shared demonstrations.
6. After an admin changes a rule, reopen your case and select **Rerun analysis**. Compare the versions and scores in history. Reruns require the staged file, which expires after seven days by default. Previous runs preserve their original results and wording.
7. Select **Sign out** when finished. An analyst can manage their own cases. A viewer can read all cases. An administrator can manage cases across accounts and review rules and audit events.

For a denied action, a parser failure or an unexpected result, record the case ID or request ID and ask the administrator to check the audit log. A low score still calls for ordinary file-handling precautions.
