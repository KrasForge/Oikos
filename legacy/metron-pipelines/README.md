# Old pipeline stacks from Metron

Compose files and start scripts for the Airflow, Marquez, MLflow, Spark/Iceberg, CDC, Qdrant and
metrics stacks of the NeuroNews era. They came to Metron with the pipelines they ran; nothing uses
them today. The pipeline code itself stays in
[Metron](https://github.com/KrasForge/Metron) under `imported/`, so the relative paths in these files
need that checkout. Metron as it is now needs none of them (`apps/metron`).
