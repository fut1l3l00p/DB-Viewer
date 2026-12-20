// Cancellable pagination + background count controller shared by App.tsx and automated behavior tests.

export function createQueryController(apiClient) {
  let viewGen = 0;
  let queryGen = 0;
  let activeQueryId = null;
  let countQueryId = null;

  const cancelPage = () => {
    const qid = activeQueryId;
    activeQueryId = null;
    if (qid) {
      void apiClient.cancelQuery(qid).catch(() => {});
    }
  };

  const cancelAll = () => {
    cancelPage();
    const cqid = countQueryId;
    countQueryId = null;
    if (cqid) {
      void apiClient.cancelQuery(cqid).catch(() => {});
    }
  };

  return {
    beginView() {
      viewGen += 1;
      queryGen += 1;
      cancelAll();
      return { viewGen, queryGen };
    },

    async loadView(params, callbacks) {
      const { viewGen: myViewGen, queryGen: myQueryGen } = this.beginView();
      const isCurrentPage = () => viewGen === myViewGen && queryGen === myQueryGen;
      const isCurrentView = () => viewGen === myViewGen;
      try {
        const qid = await apiClient.startQuery(
          params.sourceId,
          params.datasetId,
          params.filter,
          params.tzOffsetSecs,
          params.limit,
          params.sort ?? null,
        );
        if (!isCurrentPage()) {
          void apiClient.cancelQuery(qid).catch(() => {});
          return false;
        }
        activeQueryId = qid;

        const page = await apiClient.fetchQueryPage(qid, null, params.limit);
        if (!isCurrentPage()) {
          return false;
        }
        callbacks.onPage(page);

        const cqid = await apiClient.startQuery(
          params.sourceId,
          params.datasetId,
          params.filter,
          params.tzOffsetSecs,
          null,
        );
        if (!isCurrentView()) {
          void apiClient.cancelQuery(cqid).catch(() => {});
          return false;
        }
        countQueryId = cqid;
        void apiClient
          .countQuery(cqid)
          .then((count) => {
            if (isCurrentView()) {
              callbacks.onCount(count);
            }
          })
          .catch(() => {});
        return true;
      } catch (err) {
        if (isCurrentPage()) {
          callbacks.onError(err);
        }
        return false;
      }
    },

    async fetchPage(params, callbacks) {
      const myViewGen = viewGen;
      queryGen += 1;
      const myQueryGen = queryGen;
      cancelPage();
      const isCurrentPage = () => viewGen === myViewGen && queryGen === myQueryGen;

      try {
        const qid = await apiClient.startQuery(
          params.sourceId,
          params.datasetId,
          params.filter,
          params.tzOffsetSecs,
          params.limit,
          params.sort ?? null,
        );
        if (!isCurrentPage()) {
          void apiClient.cancelQuery(qid).catch(() => {});
          return false;
        }
        activeQueryId = qid;

        const page = await apiClient.fetchQueryPage(qid, params.cursor, params.limit);
        if (!isCurrentPage()) {
          return false;
        }
        callbacks.onPage(page);
        return true;
      } catch (err) {
        if (isCurrentPage()) {
          callbacks.onError(err);
        }
        return false;
      } finally {
        if (isCurrentPage() && callbacks.onFinally) {
          callbacks.onFinally();
        }
      }
    },

    dispose() {
      viewGen += 1;
      queryGen += 1;
      cancelAll();
    },
  };
}
