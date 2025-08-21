from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework import status
from rest_framework.authtoken.models import Token
from django.contrib.auth.models import User
from django.contrib.auth import authenticate
from django.core.mail import send_mail
from django.utils import timezone
from .models import VerificationCode
from .serializers import SignUpSerializer, VerifyEmailSerializer, LoginSerializer


def send_verification_email(email, code):
    """Send verification email - simplified version"""
    try:
        subject = 'Your Verification Code'
        message = f'''
        Hello!

        Your verification code is: {code}

        This code will expire in 10 minutes.

        If you didn't request this, please ignore this email.
        '''

        send_mail(
            subject=subject,
            message=message,
            from_email='noreply@example.com',
            recipient_list=[email],
        )
        return True
    except Exception as e:
        print(f"Email error: {e}")
        return False


@api_view(['POST'])
@permission_classes([AllowAny])
def signup(request):
    """Step 1: User registration"""
    serializer = SignUpSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({
            'success': False,
            'errors': serializer.errors
        }, status=400)

    data = serializer.validated_data

    # Check if user already exists
    if User.objects.filter(email=data['email']).exists():
        return Response({
            'success': False,
            'message': 'Email already registered'
        }, status=400)

    if User.objects.filter(username=data['username']).exists():
        return Response({
            'success': False,
            'message': 'Username already taken'
        }, status=400)

    # Create inactive user
    user = User.objects.create_user(
        username=data['username'],
        email=data['email'],
        first_name=data['first_name'],
        last_name=data['last_name'],
        password=data['password'],
        is_active=False  # User inactive until email verification
    )

    # Create verification code
    verification = VerificationCode.objects.create(email=data['email'])

    # Send verification email
    email_sent = send_verification_email(data['email'], verification.code)

    if not email_sent:
        user.delete()
        return Response({
            'success': False,
            'message': 'Failed to send verification email'
        }, status=500)

    return Response({
        'success': True,
        'message': f'Account created! Verification code sent to {data["email"]}'
    }, status=201)


@api_view(['POST'])
@permission_classes([AllowAny])
def verify_email(request):
    """Step 2: Email verification"""
    serializer = VerifyEmailSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({
            'success': False,
            'errors': serializer.errors
        }, status=400)

    email = serializer.validated_data['email']
    code = serializer.validated_data['code']

    # Find user
    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        return Response({
            'success': False,
            'message': 'User not found'
        }, status=404)

    # Check if already verified
    if user.is_active:
        return Response({
            'success': False,
            'message': 'Account already verified'
        }, status=400)

    # Find verification code
    try:
        verification = VerificationCode.objects.get(
            email=email,
            code=code,
            is_used=False
        )
    except VerificationCode.DoesNotExist:
        return Response({
            'success': False,
            'message': 'Invalid verification code'
        }, status=400)

    # Check if expired
    if verification.is_expired():
        return Response({
            'success': False,
            'message': 'Verification code expired'
        }, status=400)

    # Activate user
    user.is_active = True
    user.save()

    # Mark code as used
    verification.is_used = True
    verification.save()

    # Create token
    token, created = Token.objects.get_or_create(user=user)

    return Response({
        'success': True,
        'message': 'Email verified successfully!',
        'token': token.key,
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'last_name': user.last_name,
        }
    })


@api_view(['POST'])
@permission_classes([AllowAny])
def resend_code(request):
    """Step 3: Resend verification code"""
    email = request.data.get('email')
    if not email:
        return Response({
            'success': False,
            'message': 'Email required'
        }, status=400)

    # Check if user exists and is not active
    try:
        user = User.objects.get(email=email, is_active=False)
    except User.DoesNotExist:
        return Response({
            'success': False,
            'message': 'User not found or already verified'
        }, status=404)

    # Check rate limiting (1 minute)
    last_code = VerificationCode.objects.filter(email=email).order_by('-created_at').first()
    if last_code and timezone.now() < last_code.created_at + timezone.timedelta(minutes=1):
        return Response({
            'success': False,
            'message': 'Please wait 1 minute before requesting new code'
        }, status=429)

    # Create new verification code
    verification = VerificationCode.objects.create(email=email)

    # Send email
    email_sent = send_verification_email(email, verification.code)
    if not email_sent:
        return Response({
            'success': False,
            'message': 'Failed to send email'
        }, status=500)

    return Response({
        'success': True,
        'message': 'New verification code sent'
    })


@api_view(['POST'])
@permission_classes([AllowAny])
def login(request):
    """Step 4: User login"""
    serializer = LoginSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({
            'success': False,
            'errors': serializer.errors
        }, status=400)

    email = serializer.validated_data['email']
    password = serializer.validated_data['password']

    # Find user by email
    try:
        user = User.objects.get(email=email)
    except User.DoesNotExist:
        return Response({
            'success': False,
            'message': 'Invalid credentials'
        }, status=401)

    # Check if verified
    if not user.is_active:
        return Response({
            'success': False,
            'message': 'Please verify your email first'
        }, status=403)

    # Authenticate
    user = authenticate(username=user.username, password=password)
    if not user:
        return Response({
            'success': False,
            'message': 'Invalid credentials'
        }, status=401)

    # Get or create token
    token, created = Token.objects.get_or_create(user=user)

    return Response({
        'success': True,
        'message': 'Login successful',
        'token': token.key,
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'last_name': user.last_name,
        }
    })


@api_view(['POST'])
@permission_classes([IsAuthenticated])
def logout(request):
    """Logout user"""
    try:
        token = Token.objects.get(user=request.user)
        token.delete()
        return Response({
            'success': True,
            'message': 'Logged out successfully'
        })
    except Token.DoesNotExist:
        return Response({
            'success': True,
            'message': 'Already logged out'
        })


@api_view(['GET'])
@permission_classes([IsAuthenticated])
def profile(request):
    """Get user profile"""
    user = request.user
    return Response({
        'success': True,
        'user': {
            'id': user.id,
            'username': user.username,
            'email': user.email,
            'first_name': user.first_name,
            'last_name': user.last_name,
            'date_joined': user.date_joined,
        }
    })
