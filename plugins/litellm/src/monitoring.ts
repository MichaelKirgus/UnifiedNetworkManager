/**
 * Monitoring metric descriptors for the LiteLLM plugin.
 *
 * SCAFFOLD STUB (task 2): the real descriptors — llm.deployments,
 * llm.proxyHealth, llm.keys, llm.modelGroups (spec §8) — land with the
 * collector in task 4. Lives in its own module so index.ts's import is stable
 * across the task boundary (mirrors homeassistant's monitoring.ts split).
 */

import type { MetricDescriptor } from '@unm/plugin-sdk';

export const LITELLM_METRIC_DESCRIPTORS: MetricDescriptor[] = [];
