import axios from 'axios'

const apiOrigin = import.meta.env.VITE_API_URL?.replace(/\/+$/, '')
const apiBaseURL = apiOrigin ? `${apiOrigin}/api/v1` : '/api/v1'

const api = axios.create({
  baseURL: apiBaseURL,
  headers: { 'Content-Type': 'application/json' },
})

// Attach JWT token from localStorage if present
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('threxis_token') || localStorage.getItem('hackmetrix_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

// Handle 401 — clear stored token
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('hackmetrix_token')
      localStorage.removeItem('hackmetrix_user')
      localStorage.removeItem('threxis_token')
      localStorage.removeItem('threxis_user')
    }
    return Promise.reject(error)
  },
)

export default api
