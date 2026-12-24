# Production backups

Do not apply a ScheduledBackup until the Cluster can actually write one.

## Preferred (CNPG 1.26+): Barman Cloud plugin

1. Install the [Barman Cloud CNPG-I plugin](https://cloudnative-pg.io/plugin-barman-cloud/).
2. Create an `ObjectStore` pointing at your bucket (see `objectstore-scheduledbackup.example.yaml`).
3. Add the plugin to `Cluster.spec.plugins`.
4. Apply the ScheduledBackup (also in the example).

The example file is intentionally incomplete — replace bucket, region, and credential secret names before applying.

## Volume snapshots

If the StorageClass has a CSI snapshotter:

```yaml
spec:
  method: volumeSnapshot
```

`haven backup platform --now` uses this method so a misconfigured object store does not fail the request silently.

## Console

Realm-level recovery points (Time Machine) are available in the console under Security → Time Machine. Database-level backups remain operator-managed via CNPG until the v1.1 console screens land.
