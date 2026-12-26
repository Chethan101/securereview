import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useState } from 'react'
import { BrowserRouter, Route, Routes } from 'react-router'
import { ApiError } from './api.ts'
import { Layout } from './components/Layout.tsx'
import { GuestReportPage } from './pages/GuestReportPage.tsx'
import { HomePage } from './pages/HomePage.tsx'
import { NotFoundPage } from './pages/NotFoundPage.tsx'
import { ProjectPage } from './pages/ProjectPage.tsx'
import { ScanPage } from './pages/ScanPage.tsx'
import { SignInPage } from './pages/SignInPage.tsx'

function createQueryClient() {
  function checkLogin(error: Error) {
    if (error instanceof ApiError && error.status === 401) {
      client.invalidateQueries({ queryKey: ['me'] })
    }
  }
  const client = new QueryClient({
    queryCache: new QueryCache({ onError: checkLogin }),
    mutationCache: new MutationCache({ onError: checkLogin }),
    defaultOptions: {
      queries: {
        // Trying again helps when the server is briefly away, not when it says "not found".
        retry: (failures, error) =>
          failures < 2 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
      },
    },
  })
  return client
}

export function App() {
  const [queryClient] = useState(createQueryClient)
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<HomePage />} />
            <Route path="sign-in" element={<SignInPage />} />
            <Route path="report" element={<GuestReportPage />} />
            <Route path="scans/:scanId" element={<ScanPage />} />
            <Route path="projects/:projectId" element={<ProjectPage />} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  )
}
