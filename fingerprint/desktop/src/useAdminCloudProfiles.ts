// SPDX-License-Identifier: AGPL-3.0-or-later
import { useEffect, useRef, useState } from "react";
import { api, type CloudSyncProfile } from "./api";

type Snapshot = { scope: string; profiles: CloudSyncProfile[]; localProfileIds: string[]; failed: boolean };

/** Keep gateway latency independent of local refreshes and discard replies from a previous login. */
export function useAdminCloudProfiles(scope: string | null) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const refresh = useRef<() => void>(() => {});

  useEffect(() => {
    if (!scope) {
      setSnapshot(null);
      return;
    }
    let disposed = false;
    let pending = false;
    const load = async () => {
      if (pending || document.visibilityState === "hidden") return;
      pending = true;
      try {
        const { profiles, localProfileIds = [] } = await api.cloudSyncListCloud({ adminWorkspace: true });
        if (!disposed) setSnapshot({ scope, profiles, localProfileIds, failed: false });
      } catch {
        if (!disposed) setSnapshot({ scope, profiles: [], localProfileIds: [], failed: true });
      } finally {
        pending = false;
      }
    };
    refresh.current = load;
    void load();
    const timer = window.setInterval(load, 15_000);
    document.addEventListener("visibilitychange", load);
    return () => {
      disposed = true;
      refresh.current = () => {};
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", load);
    };
  }, [scope]);

  const current = snapshot?.scope === scope ? snapshot : null;
  return {
    profiles: current?.profiles ?? [],
    localProfileIds: current?.localProfileIds ?? [],
    loading: !!scope && !current,
    failed: !!current?.failed,
    refresh: () => refresh.current(),
  };
}
