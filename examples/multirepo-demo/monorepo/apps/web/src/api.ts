import axios from 'axios';

const client = axios.create({ baseURL: process.env.API_BASE_URL });

export const listQuotas = (teamId: string) => client.get(`/api/quotas/${teamId}`);
export const createQuota = (body: object) => client.post('/api/quotas', body);
export const deleteQuota = (id: string) => client.delete(`/api/quotas/${id}`);
export const dashboardToken = () => client.post('/api/dashboards/guest-token');
export const legacyReport = () => client.get('/api/reports/legacy-export');
