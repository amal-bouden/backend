from time import timezone
from django.shortcuts import render
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from rest_framework.response import Response
from rest_framework import status, views
from rest_framework_simplejwt.tokens import RefreshToken

class LoginView(views.APIView):
    def post(self, request):
        email_or_phone = request.data.get("email") or request.data.get("phone")
        password = request.data.get("password")

        # Validate input
        if not email_or_phone or not password:
            return Response({"error": "Email/Phone and password required"}, status=status.HTTP_400_BAD_REQUEST)

        # Authenticate user (assuming username field stores email/phone)
        user = authenticate(username=email_or_phone, password=password)

        if user is None:
            return Response({"error": "Invalid credentials"}, status=status.HTTP_401_UNAUTHORIZED)

        # Check if user is active (e.g., OTP verified)
        if not user.is_active:
            return Response({"error": "Account not active"}, status=status.HTTP_403_FORBIDDEN)

        # Generate JWT tokens
        refresh = RefreshToken.for_user(user)
        access = refresh.access_token

        # Optional: store device info or last login
        user.last_login = timezone.now()
        user.save(update_fields=["last_login"])

        return Response({
            "access": str(access),
            "refresh": str(refresh),
        }, status=status.HTTP_200_OK)

