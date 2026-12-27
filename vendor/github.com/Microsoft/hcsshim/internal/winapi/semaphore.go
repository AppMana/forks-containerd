//go:build windows

package winapi

//sys CreateSemaphore(sa *windows.SecurityAttributes, initialCount int32, maximumCount int32, name *uint16) (handle windows.Handle, err error) = kernel32.CreateSemaphoreW
//sys ReleaseSemaphore(semaphore windows.Handle, releaseCount int32, previousCount *int32) (err error) = kernel32.ReleaseSemaphore
