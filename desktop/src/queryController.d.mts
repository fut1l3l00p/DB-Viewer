import type { CountResult, DatasetId, PageResult, RowData, SortSpec, SourceId } from './types';

export interface QueryControllerClient {
  startQuery(
    sourceId: SourceId,
    datasetId: DatasetId,
    filter: string | null,
    tzOffsetSecs: number | null,
    pageSize: number | null,
    sort?: SortSpec[] | null,
  ): Promise<string>;
  fetchQueryPage(
    queryId: string,
    cursor: string | null,
    limit: number,
  ): Promise<PageResult<RowData>>;
  countQuery(queryId: string): Promise<CountResult>;
  cancelQuery(queryId: string): Promise<void>;
}

export interface QueryController {
  beginView(): { viewGen: number; queryGen: number };
  loadView(
    params: {
      sourceId: SourceId;
      datasetId: DatasetId;
      filter: string | null;
      tzOffsetSecs: number | null;
      limit: number;
      sort?: SortSpec[] | null;
    },
    callbacks: {
      onPage: (page: PageResult<RowData>) => void;
      onCount: (count: CountResult) => void;
      onError: (err: unknown) => void;
    },
  ): Promise<boolean>;
  fetchPage(
    params: {
      sourceId: SourceId;
      datasetId: DatasetId;
      cursor: string | null;
      filter: string | null;
      tzOffsetSecs: number | null;
      limit: number;
      sort?: SortSpec[] | null;
    },
    callbacks: {
      onPage: (page: PageResult<RowData>) => void;
      onError: (err: unknown) => void;
      onFinally?: () => void;
    },
  ): Promise<boolean>;
  dispose(): void;
}

export function createQueryController(apiClient: QueryControllerClient): QueryController;
